"""Offline conformance vectors. Run from repository root with PYTHONPATH=.:../Reticulum."""
import base64
import hashlib
import hmac
import json
import math
import platform
import struct
import sys
import tempfile
from decimal import Decimal
from pathlib import Path
from threading import Lock
from types import SimpleNamespace as Obj
from unittest.mock import patch, Mock

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import LXMF
import LXMF.LXStamper as stamps
import RNS
from RNS.Cryptography.PKCS7 import PKCS7
import RNS.vendor.umsgpack as ref

M, R, D = LXMF.LXMessage, LXMF.LXMRouter, RNS.Destination
root = Path(__file__).resolve().parents[3]
work = root / 'specs/work'
vectors = []
clock = 1700000000.25


def eq(left, right):
    if left != right or type(left) != type(right):
        raise AssertionError((left, right))


def encode(x):
    if isinstance(x, bytes):
        return dict(encoding='hex', value=x.hex())
    if isinstance(x, (list, tuple)):
        return [encode(i) for i in x]
    if isinstance(x, dict):
        if any(type(k) != str for k in x):
            return dict(map_pairs=[[encode(k), encode(v)] for k, v in x.items()])
        return {k: encode(v) for k, v in x.items()}
    return x


def add(name, claims, operation, inputs, expected, **params):
    vectors.append(encode(dict(id=name, claim_ids=claims.split(), operation=operation,
                        inputs=inputs, parameters=params, expected=expected,
                        provenance='LXMF 15ca16fc / RNS aba86469 / PyCA / checks/check.py')))


def H(data):
    return hashlib.sha256(data).digest()


def mp(x):
    # Independent MessagePack subset for these fixtures.
    if x is None:
        return b'\xc0'
    if type(x) is bool:
        return bytes([194 + x])
    if type(x) is int:
        if 0 <= x < 128:
            return bytes([x])
        for tag, size in enumerate([1, 2, 4, 8], 204):
            if 0 <= x < 1 << (size * 8):
                return bytes([tag]) + x.to_bytes(size, 'big')
    if type(x) is float:
        return struct.pack('>Bd', 203, x)
    if type(x) is bytes:
        return (bytes([196, len(x)]) if len(x) < 256 else struct.pack('>BH', 197, len(x))) + x
    if type(x) is str and len(x.encode()) < 32:
        return bytes([160 + len(x.encode())]) + x.encode()
    if type(x) is list and len(x) < 16:
        return bytes([144 + len(x)]) + b''.join(map(mp, x))
    if type(x) is dict and len(x) < 16:
        return bytes([128 + len(x)]) + b''.join(mp(k) + mp(v) for k, v in x.items())
    raise ValueError(x)


def identity(seed):
    obj = RNS.Identity(create_keys=False)
    obj.load_private_key(seed)
    pub = (x25519.X25519PrivateKey.from_private_bytes(seed[:32]).public_key().public_bytes_raw()
           + ed25519.Ed25519PrivateKey.from_private_bytes(seed[32:]).public_key().public_bytes_raw())
    eq(obj.get_public_key(), pub)
    eq(obj.hash, H(pub)[:16])
    dest = D(obj, D.OUT, D.SINGLE, 'lxmf', 'delivery')
    eq(dest.hash, H(H(b'lxmf.delivery')[:10] + H(pub)[:16])[:16])
    return dest


sk, dk = bytes(range(64)), bytes(range(64, 128))
src, dst = identity(sk), identity(dk)
S, A = src.hash, dst.hash
sign = ed25519.Ed25519PrivateKey.from_private_bytes(sk[32:]).sign
eq([M.LXMF_OVERHEAD, M.ENCRYPTED_PACKET_MDU, M.LINK_PACKET_MDU, M.PAPER_MDU],
   [16*2+64+8+8, 383, 431, (2953-6)*6//8])
add('addresses', 'addr', 'derive', dict(source=sk, destination=dk),
    [dict(public=d.identity.get_public_key(), identity=d.identity.hash, delivery=d.hash)
     for d in [src, dst]], name_utf8='lxmf.delivery')


def message(payload, method=M.DIRECT, stamp=None, ticket=None):
    raw = A + S + mp(payload)
    mid = H(raw)
    sig = sign(raw + mid)
    wire = A + S + sig + mp(payload + ([] if stamp is None else [stamp]))
    m = M(dst, src, payload[2], payload[1], payload[3], desired_method=method)
    m.timestamp = payload[0]
    if stamp is not None:
        m.defer_stamp = False
        m.stamp_cost = 4.25
        m.outbound_ticket = ticket
        if ticket is None:
            m.stamp = stamp
    m.pack()
    eq(m.packed, wire)
    parsed = M.unpack_from_bytes(wire)
    eq([parsed.timestamp, parsed.title, parsed.content, parsed.fields], payload)
    eq((parsed.hash, parsed.signature_validated, parsed.stamp), (mid, True, stamp))
    return m, dict(wire=wire, hashed=raw, message_id=mid, signed=raw+mid, signature=sig,
                   decoded=payload, stamp=stamp)


def core():
    payload = [clock, 'Я'.encode(), b'hello', {15: 2, 257: b'\x00\xff'}]
    m, result = message(payload)
    wire = m.packed
    add('direct', 'frame signature', 'pack+verify', dict(payload=payload, D=A, S=S, seed=sk[32:]), result)
    for offset in [32, wire.index(b'hello'), 16]:
        damaged = wire[:offset] + bytes([wire[offset] ^ 1]) + wire[offset+1:]
        parsed = M.unpack_from_bytes(damaged)
        reason = 'SOURCE_UNKNOWN' if offset == 16 else 'SIGNATURE_INVALID'
        eq(parsed.unverified_reason, getattr(M, reason))
        eq(parsed.signature_validated, False)
        add('flip'+str(offset), 'signature', 'verify', dict(wire=damaged, known_S=S,
            public=src.identity.get_public_key()), dict(layer='signature', reason=reason))
    try:
        M.unpack_from_bytes(wire[:96])
    except ref.InsufficientDataException:
        add('short', 'frame', 'decode', dict(wire=wire[:96]), dict(layer='MessagePack', error='insufficient data'))
    else:
        raise AssertionError('missing payload accepted')
    for n, mode, expected in [(287, 1, (1, 1)), (288, 1, (2, 1)),
                              (319, 2, (2, 1)), (320, 2, (2, 2))]:
        p = [clock, b'', b'x'*n, {}]
        trial, out = message(p, mode)
        eq((trial.method, trial.representation), expected)
        body = out['wire'][16:] if trial.method == 1 else out['wire']
        if trial.method == 1:
            eq(trial._LXMessage__as_packet().data, body)
        elif trial.representation == M.RESOURCE:
            trial.set_delivery_destination(Obj(type=D.LINK, status=RNS.Link.ACTIVE))
            with patch.object(RNS, "Resource") as resource:
                trial._LXMessage__as_resource()
                eq(resource.call_args.args[0], body)
                eq(resource.call_args.kwargs["auto_compress"], True)
        out.update(body=body, method=expected[0], representation=expected[1])
        add('size'+str(n), 'size frame', 'select', dict(payload=p, D=A, S=S, seed=sk[32:]), out, requested=mode)
    r = R.__new__(R)
    r.store = None
    r.delivery_destinations = {A: dst}
    dst.stamp_cost = None
    r.ignored_list = []
    r.locally_delivered_transient_ids = {}
    r.delivered_transient_ids_lock = Lock()
    received = []
    r.register_delivery_callback(received.append)
    states = [r.lxmf_delivery(wire, allow_duplicate=x) for x in [False, False, True]]
    eq(states, [True, False, True])
    eq(len(received), 2)
    add('repeat', 'receive', 'deliver three times', dict(wire=wire, public=src.identity.get_public_key()),
        dict(accepted=states, callbacks=2), allow_duplicate=[False, False, True])
    dst.stamp_cost = 4.25
    r.get_inbound_tickets = lambda source: []
    for case, strict, paper, flip, accepted in [
            ('strict', True, False, False, False), ('bypass', True, True, False, True),
            ('unverified', False, False, True, True)]:
        r._enforce_stamps = strict
        r.locally_delivered_transient_ids.clear()
        received.clear()
        data = wire[:32]+bytes([wire[32]^1])+wire[33:] if flip else wire
        eq(r.lxmf_delivery(data, no_stamp_enforcement=paper), accepted)
        eq(len(received), int(accepted))
        if accepted:
            eq(received[0].signature_validated, not flip)
            eq(received[0].stamp_valid, False)
        add(case, 'policy', 'delivery', dict(wire=data, public=src.identity.get_public_key()),
            dict(layer='router', accepted=accepted, callbacks=int(accepted)),
            enforce=strict, bypass=paper, cost=4.25)
    dst.stamp_cost = None
    m.state = M.SENDING
    link = Mock()
    m._LXMessage__link_packet_timed_out(Obj(destination=link))
    eq(m.state, M.OUTBOUND)
    link.teardown.assert_called_once()
    m._LXMessage__mark_delivered()
    eq(m.state, M.DELIVERED)
    add('retry', 'receipt retry', 'callbacks', ['SENDING', 'timeout', 'proof'], ['OUTBOUND', 'DELIVERED'])
    return wire


def run():
    for mod, path in [(LXMF, 'LXMF'), (RNS, '../Reticulum/RNS')]:
        eq(Path(mod.__file__).resolve(), (root/path/'__init__.py').resolve())
        print(path+'/__init__.py', mod.__version__)
    print(platform.python_version(), RNS.Cryptography.backend())
    RNS.loglevel = -1
    with patch.object(RNS.Identity, 'recall', side_effect=lambda h, **kw: {A: dst.identity, S: src.identity}.get(h)), \
         patch.object(RNS.Reticulum, 'get_instance', return_value=Obj(is_blackholed=lambda i: False)), \
         patch.object(RNS.Identity, 'get_ratchet', return_value=None), patch('time.time', return_value=clock):
        wire = core()
        edges(wire)
        extensions(wire)
    path = work/'vectors/lxmf.json'
    if sys.argv[1:] == ['--generate']:
        path.write_text(json.dumps(vectors, ensure_ascii=False, indent=2)+'\n')
    else:
        eq(sys.argv[1:], [])
        eq(vectors, json.loads(path.read_text()))
    print('OK', len(vectors), 'vectors', *sorted({c for v in vectors for c in v['claim_ids']}))


def kdf(secret, salt, length):
    return HKDF(hashes.SHA256(), length, salt, b'').derive(secret)


table = [int(Decimal(2)**(33+Decimal(i)/256)) for i in range(256)]


def proof(material, cost, rounds=0):
    fp = min(25600, max(0, math.floor(cost*256+0.5)))
    i, f = divmod(65536-fp, 256)
    limit = (table[f] << i) >> 33
    eq(limit, RNS.Stamps.target_from_cost(cost))
    block = material if not rounds else b''.join(kdf(material, H(material+mp(n)), 256) for n in range(rounds))
    eq(block, RNS.Stamps.stamp_workblock(material, expand_rounds=rounds))
    for j in range(100000):
        candidate = j.to_bytes(32, 'big')
        digest = H(block+candidate)
        number = int.from_bytes(digest, 'big')
        if number <= limit and (not rounds or int.from_bytes(H(material+candidate), 'big') > limit):
            bits = number.bit_length()
            value = (257-bits)-sum(t <= ((number << 34) >> bits) for t in table)/256
            eq(value, RNS.Stamps.stamp_value(block, candidate))
            add('proof'+str(len(vectors)), 'work' if not rounds else 'legacy', 'validate stamp',
                dict(material=material, stamp=candidate), dict(valid=True, digest=digest,
                target_hex=format(limit, 'x'), value=value, block_hash=H(block)), cost=cost, rounds=rounds)
            return candidate
    raise AssertionError('no fixture')


def seal(plain, ratchet=False):
    secret, iv = bytes(range(128, 160)), bytes(range(160, 176))
    target = bytes(range(192, 224)) if ratchet else dk[:32]
    eph = x25519.X25519PrivateKey.from_private_bytes(secret)
    pub = x25519.X25519PrivateKey.from_private_bytes(target).public_key()
    shared = eph.exchange(pub)
    keys = kdf(shared, dst.identity.hash, 64)
    pad = padding.PKCS7(128).padder()
    padded = pad.update(plain)+pad.finalize()
    enc = Cipher(algorithms.AES(keys[32:]), modes.CBC(iv)).encryptor()
    body = iv+enc.update(padded)+enc.finalize()
    token = eph.public_key().public_bytes_raw()+body+hmac.digest(keys[:32], body, 'sha256')
    args = dict(ratchets=[target] if ratchet else None, enforce_ratchets=ratchet)
    eq(dst.identity.decrypt(token, **args), plain)
    with patch.object(RNS.Cryptography.X25519PrivateKey, 'generate',
                      return_value=RNS.Cryptography.X25519PrivateKey.from_private_bytes(secret)), \
         patch('os.urandom', return_value=iv):
        eq(dst.identity.encrypt(plain, pub.public_bytes_raw() if ratchet else None), token)
    params = dict(salt=dst.identity.hash, ratchet=ratchet)
    add('seal'+str(len(plain)), 'seal', 'encrypt+decrypt', dict(ephemeral=secret, target=target,
        iv=iv, plaintext=plain), dict(shared=shared, keys=keys, padded=padded, ciphertext=token), **params)
    bad = token[:-1]+bytes([token[-1]^1])
    eq(dst.identity.decrypt(bad, **args), None)
    add('tag'+str(len(plain)), 'seal', 'decrypt', dict(target=target, ciphertext=bad),
        dict(layer='HMAC', plaintext=None), **params)
    return token


def extensions(wire):
    eq(table, list(RNS.Stamps.TAB))
    add('table', 'work', 'lookup table', dict(bits=33, steps=256), table)
    p = [clock, b'', b'test', {12: [clock+86400, bytes(range(16))]}]
    mid = H(A+S+mp(p))
    ticket = bytes(range(16, 32))
    for name, stamp, key in [('ticket', H(ticket+mid)[:16], ticket),
                             ('stamp', proof(mid, 4.25), None),
                             ('legacy', proof(mid, 4.25, 3000), None)]:
        m, out = message(p, stamp=stamp, ticket=key)
        parsed = M.unpack_from_bytes(m.packed)
        eq(parsed.validate_stamp(4.25, [ticket]), True)
        add(name, 'signature '+name, 'pack+verify', dict(payload=p, seed=sk[32:], D=A, S=S,
            ticket=key, stamp=stamp), dict(out, valid=True, value=parsed.stamp_value), cost=4.25)
    invalid = M.unpack_from_bytes(m.packed[:-1]+bytes([m.packed[-1]^1]))
    eq(invalid.signature_validated, True)
    eq(invalid.validate_stamp(4.25), False)
    add('badStamp', 'stamp signature', 'verify', dict(wire=invalid.packed, public=src.identity.get_public_key()),
        dict(layer='delivery stamp', signature=True, valid=False), cost=4.25)
    for n in (15, 16, 17):
        seal(bytes(n), n == 17)
    token = seal(wire[16:])
    sealed = A+token
    tid = H(sealed)
    pn_stamp = proof(tid, 4.25)
    entry = sealed+pn_stamp
    batch = mp([clock, [entry]])
    with patch.object(dst, 'encrypt', return_value=token) as encrypt:
        for mode in [M.PAPER, M.PROPAGATED]:
            obj, _ = message(ref.unpackb(wire[96:]), mode)
            encrypt.assert_called_with(wire[16:])
            if mode == M.PAPER:
                uri = 'lxm://'+base64.urlsafe_b64encode(sealed).decode().rstrip('=')
                eq(obj.as_uri(), uri)
                router = R.__new__(R)
                router.lxmf_propagation = Mock(return_value=True)
                eq(router.ingest_lxm_uri(uri), True)
                eq(router.lxmf_propagation.call_args.args[0], sealed)
                add('paper', 'paper', 'encode+ingest', dict(sealed=sealed), dict(uri=uri, decoded=sealed))
            else:
                obj.propagation_stamp = pn_stamp
                obj.packed = None
                obj.pack()
                eq(obj.transient_id, tid)
                eq(obj.propagation_packed, batch)
                eq(obj.representation, M.PACKET)
                add('batch', 'batch', 'pack', dict(sealed=sealed, stamp=pn_stamp, time=clock),
                    dict(tid=tid, entry=entry, wire=batch, decoded=[clock, [entry]]))
        eq(encrypt.call_count, 2)
    for length in (144, 145):
        data = bytes(length)
        valid = stamps.validate_pn_stamp(data, 0)[0] is not None
        eq(valid, length > 144)
        add('pnSize'+str(length), 'batch', 'validate pn stamp', dict(entry=data),
            dict(layer='PN stamp', valid=valid), cost=0)
    node(batch, entry, tid, wire)
    state_sequences(configured_node(entry))
    for n, result in [(0, bytes(16)), (2, bytes(14)), (17, None)]:
        block = bytes(15)+bytes([n])
        try:
            actual = PKCS7.unpad(block)
        except ValueError:
            eq(result, None)
            expected = dict(layer='PKCS7.unpad', error='ValueError')
        else:
            eq(actual, result)
            expected = dict(plaintext=result)
        add('padding'+str(n), 'seal', 'reference unpad only', block, expected, block_size=16)


def node(batch, entry, tid, wire):
    r = R.__new__(R)
    dst.display_name = 'Узел'
    dst.stamp_cost = 4.251
    r.delivery_destinations = {A: dst}
    announce = r.get_announce_app_data(A)
    fields = ['Узел'.encode(), 5, [0], 4.25]
    eq(announce, mp(fields))
    eq(LXMF.display_name_from_app_data(announce), 'Узел')
    eq(LXMF.stamp_cost_from_app_data(announce), 4.25)
    eq(LXMF.compression_support_from_app_data(announce), True)
    add('announce', 'announce', 'announce', dict(name='Узел', cost=4.251), dict(wire=announce, decoded=fields))
    for raw, name, comp in [(b'Bob', 'Bob', True), (mp([b'Bob', None, []]), 'Bob', False)]:
        eq(LXMF.display_name_from_app_data(raw), name)
        eq(LXMF.compression_support_from_app_data(raw), comp)
        add('name'+str(comp), 'announce', 'decode', raw, dict(name=name, compression=comp))
    r.name = 'PN'
    r.propagation_node = True
    r.from_static_only = False
    r.propagation_per_transfer_limit = 256
    r.propagation_per_sync_limit = 10240
    r.propagation_stamp_cost = 22.5
    r.propagation_stamp_cost_flexibility = 3.0
    r.peering_cost = 23.2
    fields = [False, int(clock), True, 256, 10240, [23, 3, 24],
              {254: 'lxmd', 0: '1.3.2', 1: b'PN'}, [22.5, 3.0, 23.2]]
    eq(r.get_propagation_node_app_data(), mp(fields))
    for n in (6, 7, 8):
        raw = mp(fields[:n])
        eq(LXMF.pn_announce_data_is_valid(raw), n >= 7)
        cost = [None, 23, 22.5][n-6]
        eq(LXMF.pn_stamp_cost_from_app_data(raw), cost)
        add('pnAnnounce'+str(n), 'pnannounce', 'announce', fields[:n],
            dict(wire=raw, valid=n >= 7, cost=cost, layer='PN announce'))
    r.identity = dst.identity
    r.peering_cost = 4.25
    r.propagation_stamp_cost = 5.25
    r.propagation_stamp_cost_flexibility = 1.0
    r.propagation_static_peer_sequential = False
    r.propagation_sequential_validation = True
    r.propagation_max_inbound_syncs = 3
    r.accepted_offer_links_lock = Lock()
    r.validating_pn_stamps_from = {}
    r.throttled_peers = {}
    r.accepted_offer_links = {}
    r.validated_peer_links = {}
    r.static_peers = []
    r.auth_required = False
    r.client_propagation_messages_served = 0
    r.client_propagation_messages_received = 0
    r.propagation_entries = {}
    r.store = None
    r.processed_transient_ids_lock = Lock()
    r.locally_processed_transient_ids = {}
    r.delivery_destinations = {}
    r.enqueue_peer_distribution = Mock()
    material = dst.identity.hash + src.identity.hash
    key = proof(material, 4.25)
    eq(stamps.validate_peering_key(material, proof(material, 4.25, 25), 4.25), True)
    legacy = proof(tid, 4.25, 1000)
    eq(stamps.validate_pn_stamp(entry[:-32]+legacy, 4.25)[0], tid)

    def rpc(name, path, request, response, identity=src.identity):
        decoded = ref.unpackb(mp(request))
        before = list(r.propagation_entries)
        if path == '/offer':
            result = r.offer_request(path, decoded, None, bytes(16), identity, clock)
        else:
            result = r.message_get_request(path, decoded, None, identity, clock)
        eq(result, response)
        eq(ref.packb(result), mp(response))
        add(name, path[1:], 'RNS request data', dict(data=request, path=path, stored_ids=before,
            entry=entry if before else None, remote=identity.hash if identity else None),
            dict(request_bytes=mp(request), response=response, response_bytes=mp(response),
                 remaining=list(r.propagation_entries)), node=r.identity.hash, peering_cost=4.25)

    link = Mock(link_id=bytes(16))
    link.get_remote_identity.return_value = None
    multi = mp([clock, [entry, entry]])
    r.propagation_resource_concluded(Obj(status=RNS.Resource.COMPLETE, link=link,
                                         data=Obj(read=lambda: multi)))
    link.teardown.assert_called_once()
    eq(r.propagation_entries, {})
    add('anonymousBatch', 'resource', 'receive complete Resource', dict(batch=multi, remote=None),
        dict(layer='peering', teardown=True, stored=[]))
    rpc('all', '/offer', [key, [tid]], True)
    rpc('badKey', '/offer', [bytes(32), [tid]], 243)
    rpc('anonymous', '/get', [None, None], 240, None)
    with tempfile.TemporaryDirectory() as directory:
        r.messagepath = directory
        packet = Mock(destination_type=D.LINK)
        r.propagation_packet(batch, packet)
        packet.prove.assert_called_once()
        eq(Path(r.propagation_entries[tid][1]).read_bytes(), entry)
        bad = mp([clock, [entry[:-32]+bytes(32)]])
        with patch.object(RNS, 'Packet') as send:
            r.propagation_packet(bad, packet)
            send.assert_called_once_with(packet.link, mp([245]))
            packet.link.teardown.assert_called_once()
            packet.prove.assert_called_once()
        add('reject', 'pnreceive', 'receive Link packet', bad,
            dict(layer='PN stamp', signal=mp([245]), proof=False, teardown=True), cost=5.25, flex=1.0, injected_effective_cost=True)
        add('store', 'pnreceive', 'receive Link packet', batch,
            dict(stored=entry, tid=tid, proof=True), cost=5.25, flex=1.0, injected_effective_cost=True)
        rpc('none', '/offer', [key, [tid]], False)
        rpc('some', '/offer', [key, [tid, bytes(32)]], [bytes(32)])
        rpc('other', '/get', [[tid], [tid]], [])
        rpc('list', '/get', [None, None], [tid], dst.identity)
        limit = (40+len(entry))/1000
        rpc('skip', '/get', [[tid], [], limit-0.001], [], dst.identity)
        rpc('fetch', '/get', [[tid], [], limit], [entry[:-32]], dst.identity)
        rpc('delete', '/get', [None, [tid]], [], dst.identity)
        eq(list(Path(directory).iterdir()), [])
    r.locally_processed_transient_ids.clear()
    r.delivery_destinations = {A: dst}
    r.delivered_transient_ids_lock = Lock()
    r.locally_delivered_transient_ids = {}
    r.ignored_list = []
    dst.stamp_cost = None
    inbox = []
    r.register_delivery_callback(inbox.append)
    eq(r.lxmf_propagation(entry[:-32]), True)
    eq(r.lxmf_propagation(entry[:-32]), False)
    eq([m.packed for m in inbox], [wire])
    add('local', 'pnreceive', 'receive twice', dict(sealed=entry[:-32], recipient=dk,
        public=src.identity.get_public_key()), dict(delivered=[wire], duplicate=True))


    r.save_locally_delivered_transient_ids = Mock()
    link = Mock()
    with patch.object(r, 'lxmf_propagation', return_value=False):
        r.message_get_response(Obj(response=[entry[:-32]], link=link))
    eq(link.request.call_args.args, ('/get', [None, [tid]]))
    add('ack', 'ack', 'client callback', dict(response=[entry[:-32]], local_result=False),
        dict(path='/get', data=[None, [tid]], state='PR_COMPLETE'))
    eq(r.propagation_transfer_state, R.PR_COMPLETE)


def configured_node(entry):
    class BeforeRegistration(Exception):
        pass

    r = R.__new__(R)
    with tempfile.TemporaryDirectory() as directory, patch.object(sys.modules[R.__module__], 'LXMFStore', return_value=None), \
         patch.object(RNS.Reticulum, 'get_instance', side_effect=BeforeRegistration):
        try:
            r.__init__(storagepath=directory, propagation_cost=5.25, propagation_cost_flexibility=1.0)
        except BeforeRegistration:
            pass
        else:
            raise AssertionError('missing registration boundary')
        r.propagation_node = True
        r.from_static_only = False
        fields = [False, int(clock), True, 256, 10240, [13, 1, 24],
                  {254: 'lxmd', 0: '1.3.2'}, [13.0, 1.0, 23.2]]
        announce = r.get_propagation_node_app_data()
        eq(announce, mp(fields))
        r.outbound_propagation_node = D.hash_from_name_and_identity('lxmf.propagation', dst.identity)
        with patch.object(RNS.Identity, 'recall_app_data', return_value=announce):
            cost = r.get_outbound_propagation_cost()
        eq(cost, 13.0)
        foreign = fields[:5]+[[6, 1, 24], fields[6], [5.25, 1.0, 23.2]]
        with patch.object(RNS.Identity, 'recall_app_data', return_value=mp(foreign)):
            eq(r.get_outbound_propagation_cost(), 5.25)
        eq(stamps.validate_pn_stamp(entry, 4.25)[2], 4.296875)
        eq(stamps.validate_pn_stamp(entry, 12.0)[0], None)
        sealed = entry[:-32]
        tid = H(sealed)
        stamp = proof(tid, cost)
        stored = sealed+stamp
        batch = mp([clock, [stored]])
        with patch.object(dst, 'encrypt', return_value=sealed[16:]):
            m = M(dst, src, b'hello', 'Я'.encode(), {15: 2, 257: b'\x00\xff'}, desired_method=M.PROPAGATED)
            m.timestamp = clock
            m.propagation_stamp = stamp
            m.pack()
        eq(m.propagation_packed, batch)
        eq(m.representation, M.PACKET)
        r.messagepath = directory
        r.propagation_entries = {}
        r.enqueue_peer_distribution = Mock()
        r.client_propagation_messages_received = 0
        packet = Mock(destination_type=D.LINK)
        r.propagation_packet(batch, packet)
        packet.prove.assert_called_once()
        eq(Path(r.propagation_entries[tid][1]).read_bytes(), stored)
        add('configuredPN', 'pnannounce batch pnreceive', 'configure, announce, pack and receive Packet',
            dict(weak_entry=entry, foreign_announce=mp(foreign), stamp=stamp, time=clock),
            dict(announce=announce, decoded=fields, foreign_target=5.25, threshold=12.0,
                 weak_value=4.296875, weak_rejected_at='PN stamp', tid=tid, wire=batch,
                 decoded_batch=[clock, [stored]], stored=stored, proof=True),
            propagation_cost=5.25, flex=1.0, peering_cost=23.2)
    return r


def state_sequences(r):
    pn = r.outbound_propagation_node
    r.peers = {}
    r.max_peers = 20
    history = []
    announcements = [[100, 22], [90, 21], [89, 20], [90, 19]]
    for timestamp, price in announcements:
        r.peer(pn, timestamp, 256, 10240, price, 3, 23, {})
        peer = r.peers[pn]
        history.append([peer.peering_timebase, peer.propagation_stamp_cost])
    eq(history, [[0, 22], [90, 21], [90, 21], [90, 21]])
    r.unpeer(pn, 90)
    eq(r.peers, {})
    add('peerOrder', 'discovery pnannounce', 'peer then unpeer',
        dict(pn=pn, time_price=announcements, unpeer=90),
        dict(timebase_price=history, removed=True), transfer=256, sync=10240, flex=3, peering=23)

    r.propagation_transfer_state = R.PR_PATH_REQUESTED
    r.wants_download_on_path_available_from = pn
    r.wants_download_on_path_available_timeout = 10

    def cancel(_):
        r.cancel_propagation_node_requests()
        eq(r.propagation_transfer_state, R.PR_IDLE)
        eq(r.wants_download_on_path_available_from, None)

    with patch('time.time', side_effect=[9, 11]), patch('time.sleep', side_effect=cancel) as wait, \
         patch.object(RNS.Transport, 'has_path', return_value=False):
        r._LXMRouter__request_messages_path_job()
        wait.assert_called_once_with(0.1)
    eq(r.propagation_transfer_state, R.PR_NO_PATH)
    add('cancelPath', 'download', 'cancel during path wait',
        dict(pn=pn, initial='PR_PATH_REQUESTED', cancel_at=9, wake_at=11),
        ['PR_IDLE', 'PR_NO_PATH'], deadline=10, has_path=False)

    a, b = [message([clock, b'', body, {}])[0] for body in (b'A', b'B')]
    for m in (a, b):
        m.method, m.state = M.PROPAGATED, M.OUTBOUND
        m.send = Mock(side_effect=lambda msg=m: setattr(msg, 'state', M.SENDING))
    r.slow_path = r.slow_path_held = lambda *args: False
    r.destination_round_trip = lambda _: 1
    link = Mock(status=RNS.Link.ACTIVE)
    r.pending_outbound = [a]
    with patch.object(RNS.Transport, 'has_path', return_value=True), \
         patch.object(RNS.Identity, 'recall', return_value=dst.identity), \
         patch.object(RNS, 'Link', return_value=link):
        r.process_outbound()
    link.set_packet_callback.assert_called_once_with(r.propagation_transfer_signalling_packet)
    r.process_outbound()
    a.send.assert_called_once()
    a._LXMessage__mark_propagated()
    r.process_outbound()
    eq(r.pending_outbound, [])
    r.pending_outbound.append(b)
    r.process_outbound()
    b.send.assert_called_once()
    signal = mp([245])
    with patch.object(r, 'cancel_outbound', wraps=r.cancel_outbound) as cancel_request:
        link.set_packet_callback.call_args.args[0](signal, Obj(link=link))
        cancel_request.assert_called_once_with(a.message_id, cancel_state=M.REJECTED)
    eq((a.state, b.state), (M.SENT, M.SENDING))
    eq(r.pending_outbound, [b])
    add('rejectReuse', 'receipt pnreceive batch', 'send A, proof A, send B, reject B',
        dict(pn=pn, mids=[a.message_id, b.message_id], signal=signal),
        dict(cancel_target=a.message_id, requested='REJECTED', states=['SENT', 'SENDING'],
             pending=[b.message_id]), carrier='PROPAGATED Packet', same_link=True)

    for method, final in [('PROPAGATED', 'SENT'), ('DIRECT', 'DELIVERED')]:
        events = []
        m = message([clock, b'', method.encode(), {}])[0]
        m.method, m.state = getattr(M, method), M.SENDING
        r.pending_outbound = [m]
        m.register_failed_callback(lambda msg: events.append(('failure', msg.state)))
        m.register_delivery_callback(lambda msg: events.append(('delivery', msg.state)))
        r.cancel_outbound(m.message_id)
        eq(r.pending_outbound, [])
        if method == 'DIRECT':
            m._LXMessage__mark_delivered()
        else:
            m._LXMessage__mark_propagated()
        eq(events, [('failure', M.CANCELLED), ('delivery', getattr(M, final))])
        add('late'+method, 'receipt retry', 'Packet callbacks',
            ['SENDING', 'cancel', 'proof'], dict(pending=[], failure='CANCELLED', delivery=final),
            method=method)


def edges(wire):
    for stamped in [False, True]:
        payload = ref.unpackb(wire[96:])
        raw = mp(payload).replace(b'\xc4\x05hello', b'\xc5\x00\x05hello')
        h = A+S+raw
        sig = sign(h+H(h))
        if stamped:
            raw = b'\x95'+raw[1:]+mp(bytes(32))
        test = A+S+sig+raw
        obj = M.unpack_from_bytes(test)
        eq(obj.signature_validated, not stamped)
        eq(obj.hash, H(A+S+mp(payload)) if stamped else H(h))
        add('nonminimal'+str(stamped), 'signature', 'verify', dict(wire=test, public=src.identity.get_public_key()),
            dict(layer='signature', valid=not stamped, message_id=obj.hash))
    for n in (255, 256):
        p = [clock, b'', bytes(n), {}]
        trial, out = message(p)
        add('bin'+str(n), 'frame', 'pack', dict(payload=p, seed=sk[32:], D=A, S=S), out)
    for mode, lengths in [(M.PAPER, [2015, 2016]), (M.PROPAGATED, [80, 81])]:
        for n in lengths:
            p = [clock, b'', bytes(n), {}]
            plain = message(p)[0].packed[16:]
            sealed = A+seal(plain)
            trial = M(dst, src, p[2], desired_method=mode)
            trial.timestamp = clock
            trial.propagation_stamp = bytes(32)
            with patch.object(dst, 'encrypt', return_value=sealed[16:]):
                try:
                    trial.pack()
                except TypeError:
                    eq(len(sealed) > M.PAPER_MDU and mode == M.PAPER, True)
                    out = dict(layer='paper size', error='TypeError')
                else:
                    if mode == M.PAPER:
                        eq(trial.paper_packed, sealed)
                        eq(len(sealed) <= M.PAPER_MDU, True)
                        out = dict(uri=trial.as_uri())
                    else:
                        batch = mp([clock, [sealed+bytes(32)]])
                        eq(trial.propagation_packed, batch)
                        eq(trial.representation, 1 if len(batch) <= 319 else 2)
                        if trial.representation == M.RESOURCE:
                            trial.set_delivery_destination(Obj(type=D.LINK, status=RNS.Link.ACTIVE))
                            with patch.object(RNS, 'Resource') as resource:
                                trial._LXMessage__as_resource()
                                eq(resource.call_args.args[0], batch)
                                eq(resource.call_args.kwargs['app_flag'], True)
                        out = dict(batch=batch, representation=trial.representation)
            add('boundary'+str(n), 'paper' if mode == M.PAPER else 'batch', 'select',
                dict(sealed=sealed, stamp=bytes(32) if mode == M.PROPAGATED else None, time=clock), out)


if __name__ == '__main__':
    run()
