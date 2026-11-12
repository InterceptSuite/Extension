"""Tests for the HTTP/3 decoder. Run from this folder with: python -m unittest

The QPACK byte strings below were produced by the lsqpack encoder (pylsqpack) and checked against its decoder, so the
decoder under test is compared with an independent implementation rather than with its own encoder.
"""
import os
import sys
import types
import unittest

for _name in ('InterceptSuite', 'InterceptSuite.Extensions', 'InterceptSuite.Extensions.APIs'):
    sys.modules.setdefault(_name, types.ModuleType(_name))
_logging = types.ModuleType('InterceptSuite.Extensions.APIs.Logging')
_logging.ExtensionLogger = type('ExtensionLogger', (), {'Log': staticmethod(lambda message: None)})
sys.modules['InterceptSuite.Extensions.APIs.Logging'] = _logging

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import http3_decoder as h3  # noqa: E402

CLIENT = 'Client->Server'
SERVER = 'Server->Client'

# Four requests on streams 0, 4, 8 and 12 sharing one dynamic table (capacity 4096).
SHARED_ENCODER = [
    '3fe11f',
    'c0889d95e81c6ba4a84fff208aa071ac4a0c5a92c0570765f2b485a4ff027631',
]
SHARED_SECTIONS = {
    0: '0000d1d750889d95e81c6ba4a84f51032f70305f508aa071ac4a0c5a92c057072df2b485a4ff027631dd',
    4: '0482d1d71051032f70341112dd',
    8: '0400d1d78251032f70388180dd',
    12: '0400d1d782518362b08b8180dd',
}

# Responses from a second encoder (the server side) with its own table.
RESPONSE_ENCODER = [
    '3fe11f',
    'ff1d8aa071ac82d9dcb63025c1ce984150831ea80719242cbf6a6b1a67818fb531a535eaaa8f5f69f2b585ed6950958d2787b0bd9694de4b27',
]
RESPONSE_SECTIONS = {
    0: '0000d9f45f4d8aa071ac82d9dcb63025c15e984150831ea80719242cbf6a6b1a67818fb531a535eaaa8f5f2f02f2b585ed6950958d2787b0bd9694de4b27',
    4: '0482d9f4101112',
    8: '0400d9f4828180',
}

# A table of 160 bytes, so entries are evicted as new ones arrive.
EVICT_ENCODER = [
    '3f8101',
    '43782d61851d15ce358143782d62858ec1f73ac0',
    '43782d6300',
    '43782d6100',
]
EVICT_SECTIONS = {
    0: '0000d923782d61851d15ce358123782d62858ec1f73ac023782d638724e3b28315607f',
    4: '0381d9101123782d638724e3b2831560ff',
    8: '0480d941851d15ce358340858ec1f73ac1008724e3b28315617f',
    12: '0580d900851d15ce358323782d62858ec1f73ac123782d638724e3b28315667f',
    24: '0000d923782d61851d15ce359923782d62868ec1f73accff23782d638724e3b28315673f',
}

SERVER_SETTINGS_4096 = b'\x00\x04\x03\x01\x50\x00'      # control stream: SETTINGS { QPACK_MAX_TABLE_CAPACITY = 4096 }


def varint(v):
    if v < 64:
        return bytes([v])
    return bytes([0x40 | (v >> 8), v & 0xff])


def headers_frame(section_hex):
    section = bytes.fromhex(section_hex)
    return b'\x01' + varint(len(section)) + section


def packet(packet_id, direction, stream_id, data, dropped=False):
    return {'packet_id': packet_id, 'direction': direction, 'forwarded_data': data, 'captured_data': data,
            'modified': False, 'dropped': dropped, 'stream_id': stream_id, 'protocol': 'QUIC', 'timestamp': ''}


class FakeApi:
    def __init__(self, packets):
        self.packets = packets
        self.calls = 0

    def get_packets(self, direction=None):
        self.calls += 1
        return list(self.packets)


class OldApi:
    """An InterceptSuite that has no get_packets."""


def context(raw, direction=CLIENT, stream_id=4, packet_id=100):
    return {'raw_data': raw, 'data': raw.decode('latin-1'), 'direction': direction, 'alpn': 'h3',
            'connection_id': 5, 'packet_id': packet_id, 'stream_id': stream_id}


def client_connection(encoder_chunks, first_id=1):
    """Earlier packets of a client: its control stream, the server's SETTINGS, then the encoder stream in chunks."""
    packets = [packet(first_id, SERVER, 3, SERVER_SETTINGS_4096), packet(first_id + 1, CLIENT, 6, b'\x02')]
    for offset, chunk in enumerate(encoder_chunks):
        packets.append(packet(first_id + 2 + offset, CLIENT, 6, bytes.fromhex(chunk)))
    return packets


def decode(raw, packets, direction=CLIENT):
    handler = h3._HTTP3Handler(FakeApi(packets))
    return handler.fetchdata(context(raw, direction))


REQUEST_4_TEXT = '\n'.join([
    'GET https://h3.lab.test/p4 HTTP/3',
    'user-agent: lab-client/1.0',
    'x-demo: v1',
    'accept: */*',
])


class DynamicTableTests(unittest.TestCase):
    def test_rfc9204_appendix_b2_encoder_stream(self):
        data = bytes.fromhex('3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468')
        table = h3._DynamicTable()
        h3._read_encoder_stream(table, data)
        self.assertEqual(table.count, 2)
        self.assertEqual(table.lookup(0), (':authority', 'www.example.com'))
        self.assertEqual(table.lookup(1), (':path', '/sample/path'))

    def test_a_partial_instruction_at_the_end_is_left_for_later(self):
        data = bytes.fromhex('3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d')
        table = h3._DynamicTable()
        h3._read_encoder_stream(table, data)
        self.assertEqual(table.count, 1)

    def test_oldest_entries_are_evicted_when_the_capacity_is_reduced(self):
        table = h3._DynamicTable()
        table.set_capacity(200)
        table.insert(b'a', b'1')
        table.insert(b'b', b'2')
        table.set_capacity(40)
        with self.assertRaises(KeyError):
            table.lookup(0)
        self.assertEqual(table.lookup(1), ('b', '2'))

    def test_inserting_makes_room_by_evicting_the_oldest_entries(self):
        table = h3._DynamicTable()
        table.set_capacity(100)
        for name, value in ((b'a', b'1'), (b'b', b'2'), (b'c', b'3')):      # 34 bytes each, the third does not fit
            table.insert(name, value)
        with self.assertRaises(KeyError):
            table.lookup(0)
        self.assertEqual(table.lookup(1), ('b', '2'))
        self.assertEqual(table.lookup(2), ('c', '3'))

    def test_required_insert_count_wraps_around_the_table_size(self):
        self.assertEqual(h3._required_insert_count(0, 4096, 10), 0)
        self.assertEqual(h3._required_insert_count(3, 220, 2), 2)       # RFC 9204 appendix B.2
        self.assertEqual(h3._required_insert_count(2, 96, 12), 13)      # 3 entries, a range of 6: encoded 2 is 13 after a wrap
        self.assertEqual(h3._required_insert_count(6, 96, 7), 5)        # the first guess, 11, is too high for 7 inserts


class RequestTests(unittest.TestCase):
    def test_a_request_using_the_table_shows_the_real_headers(self):
        raw = headers_frame(SHARED_SECTIONS[4])
        self.assertEqual(decode(raw, client_connection(SHARED_ENCODER)), REQUEST_4_TEXT)

    def test_relative_references_resolve_too(self):
        raw = headers_frame(SHARED_SECTIONS[8])
        text = decode(raw, client_connection(SHARED_ENCODER))
        self.assertEqual(text, REQUEST_4_TEXT.replace('/p4', '/p8'))

    def test_a_request_that_needs_no_table_does_not_ask_for_packets(self):
        api = FakeApi(client_connection(SHARED_ENCODER))
        text = h3._HTTP3Handler(api).fetchdata(context(headers_frame(SHARED_SECTIONS[0])))
        self.assertIn('GET https://h3.lab.test/p0 HTTP/3', text)
        self.assertEqual(api.calls, 0)

    def test_instructions_split_across_chunks_are_joined(self):
        whole = bytes.fromhex(SHARED_ENCODER[1])
        chunks = [whole[:7].hex(), whole[7:19].hex(), whole[19:].hex()]
        raw = headers_frame(SHARED_SECTIONS[4])
        self.assertEqual(decode(raw, client_connection([SHARED_ENCODER[0]] + chunks)), REQUEST_4_TEXT)

    def test_only_the_encoder_stream_is_used_when_other_streams_are_interleaved(self):
        packets = client_connection(SHARED_ENCODER)
        packets += [
            packet(20, CLIENT, 10, b'\x03\xc0\x88\x9d'),            # the client's decoder stream: bytes that look like an insert
            packet(21, CLIENT, 8, headers_frame(SHARED_SECTIONS[8])),
            packet(22, SERVER, 7, bytes.fromhex(RESPONSE_ENCODER[1])),   # the server's encoder stream is another table
        ]
        raw = headers_frame(SHARED_SECTIONS[4])
        self.assertEqual(decode(raw, packets), REQUEST_4_TEXT)

    def test_evicted_entries_do_not_break_later_requests(self):
        packets = [packet(1, SERVER, 3, b'\x00\x04\x04\x01\x40\xa0'), packet(2, CLIENT, 6, b'\x02')]
        packets += [packet(3 + i, CLIENT, 6, bytes.fromhex(chunk)) for i, chunk in enumerate(EVICT_ENCODER)]
        text = h3._HTTP3Handler(FakeApi(packets))
        expected = {12: 'charlie-3', 24: 'charlie-6'}
        for stream, value in expected.items():
            out = text.fetchdata(context(b'\x01' + varint(len(bytes.fromhex(EVICT_SECTIONS[stream]))) +
                                         bytes.fromhex(EVICT_SECTIONS[stream]), CLIENT, stream))
            self.assertIn('x-c: ' + value, out)

    def test_a_request_logged_before_its_table_entries_still_resolves(self):
        """The client sends the request and the inserts together; the history can hold the request first."""
        request_id = 3
        packets = [
            packet(1, SERVER, 3, SERVER_SETTINGS_4096),
            packet(2, CLIENT, 6, b'\x02'),
            packet(request_id, CLIENT, 4, headers_frame(SHARED_SECTIONS[4])),
            packet(4, CLIENT, 6, bytes.fromhex(SHARED_ENCODER[0])),
            packet(5, CLIENT, 6, bytes.fromhex(SHARED_ENCODER[1])),
        ]
        handler = h3._HTTP3Handler(FakeApi(packets))
        raw = headers_frame(SHARED_SECTIONS[4])
        self.assertEqual(handler.fetchdata(context(raw, packet_id=request_id)), REQUEST_4_TEXT)

    def test_entries_inserted_after_the_request_do_not_evict_the_ones_it_uses(self):
        """A 130 byte table: the insert that follows the response evicts entry 0, which the response refers to."""
        response = headers_frame('0381d91011')
        first_inserts = '3f63' + '65f2b0c631ff8aee3a2d2ac318c6b1ea2f65f2b471c71f8bee3a2d2ad1c71c6b1ea2ff'
        packets = [
            packet(1, CLIENT, 2, b'\x00\x04\x03\x01\x40\x82'),
            packet(2, SERVER, 7, b'\x02'),
            packet(3, SERVER, 7, bytes.fromhex(first_inserts)),
            packet(4, SERVER, 4, response),
            packet(5, SERVER, 7, bytes.fromhex('65f2b0c631ff00')),
        ]
        text = h3._HTTP3Handler(FakeApi(packets)).fetchdata(context(response, SERVER, 4, packet_id=4))
        self.assertEqual(text, 'HTTP/3 200\nx-aaaa: value-aaaa-one\nx-bbbb: value-bbbb-one')

    def test_a_request_with_no_packet_id_uses_everything_stored(self):
        handler = h3._HTTP3Handler(FakeApi(client_connection(SHARED_ENCODER)))
        data = context(headers_frame(SHARED_SECTIONS[4]), packet_id=0)
        self.assertEqual(handler.fetchdata(data), REQUEST_4_TEXT)

    def test_a_dropped_encoder_chunk_is_not_used(self):
        packets = client_connection(SHARED_ENCODER[:1])
        packets.append(packet(9, CLIENT, 6, bytes.fromhex(SHARED_ENCODER[1]), dropped=True))
        text = decode(headers_frame(SHARED_SECTIONS[4]), packets)
        self.assertIn('[dynamic table entry', text)


class ResponseTests(unittest.TestCase):
    def test_a_response_uses_the_servers_table_not_the_clients(self):
        packets = client_connection(SHARED_ENCODER)
        packets += [packet(30, SERVER, 7, b'\x02'), packet(31, SERVER, 7, bytes.fromhex(RESPONSE_ENCODER[0] + RESPONSE_ENCODER[1])),
                    packet(32, CLIENT, 2, b'\x00\x04\x03\x01\x50\x00')]
        text = decode(headers_frame(RESPONSE_SECTIONS[4]), packets, direction=SERVER)
        self.assertEqual(text, '\n'.join([
            'HTTP/3 200',
            'content-type: text/html; charset=utf-8',
            'server: lab-server/2.0',
            'set-cookie: session=abcdef; Path=/; HttpOnly',
            'x-request-id: req-fixed',
        ]))


class MissingDataTests(unittest.TestCase):
    def assert_unresolved(self, text, reason):
        self.assertIn('[dynamic table entry', text)
        self.assertIn(reason, text)

    def test_a_request_that_arrived_before_its_table_entries_says_so(self):
        packets = client_connection(SHARED_ENCODER[:1])
        text = decode(headers_frame(SHARED_SECTIONS[4]), packets)
        self.assert_unresolved(text, 'needs 3 table inserts')

    def test_packets_without_a_stream_id_cannot_be_used(self):
        packets = client_connection(SHARED_ENCODER)
        for p in packets:
            p['stream_id'] = -1
        self.assert_unresolved(decode(headers_frame(SHARED_SECTIONS[4]), packets), 'no stream id')

    def test_no_encoder_stream_in_the_packets_of_the_connection(self):
        self.assert_unresolved(decode(headers_frame(SHARED_SECTIONS[4]), []), 'no QPACK encoder stream')

    def test_an_app_without_get_packets_is_reported(self):
        handler = h3._HTTP3Handler(OldApi())
        text = handler.fetchdata(context(headers_frame(SHARED_SECTIONS[4])))
        self.assert_unresolved(text, 'packets of a connection')

    def test_an_error_from_get_packets_is_reported_not_raised(self):
        class Broken:
            def get_packets(self, direction=None):
                raise RuntimeError('boom')
        text = h3._HTTP3Handler(Broken()).fetchdata(context(headers_frame(SHARED_SECTIONS[4])))
        self.assert_unresolved(text, 'boom')

    def test_an_unresolved_request_cannot_be_edited(self):
        handler = h3._HTTP3Handler(FakeApi([]))
        data = context(headers_frame(SHARED_SECTIONS[4]))
        data['edited_data'] = REQUEST_4_TEXT.replace('/p4', '/changed')
        self.assertIsNone(handler.updatedata(data))


class EditTests(unittest.TestCase):
    def test_editing_a_table_based_request_gives_a_block_that_needs_no_table(self):
        raw = headers_frame(SHARED_SECTIONS[4])
        handler = h3._HTTP3Handler(FakeApi(client_connection(SHARED_ENCODER)))
        data = context(raw)
        data['edited_data'] = REQUEST_4_TEXT.replace('/p4', '/changed')

        edited = handler.updatedata(data)

        self.assertIsNotNone(edited)
        text = h3._decode(edited.encode('latin-1'), None)
        self.assertEqual(text, REQUEST_4_TEXT.replace('/p4', '/changed'))

    def test_an_edit_that_changes_nothing_returns_none(self):
        raw = headers_frame(SHARED_SECTIONS[4])
        handler = h3._HTTP3Handler(FakeApi(client_connection(SHARED_ENCODER)))
        data = context(raw)
        data['edited_data'] = REQUEST_4_TEXT
        self.assertIsNone(handler.updatedata(data))


class RegistrationTests(unittest.TestCase):
    def test_the_handler_gets_the_api(self):
        registered = []

        class Interceptor:
            def set_extension_name(self, name): pass
            def set_extension_version(self, version): pass
            def AddDataViewerTab(self, name, handler): registered.append(handler)

        api = Interceptor()
        h3.InterceptSuiteExtension().register_interceptor_api(api)
        self.assertIs(registered[0]._api, api)


if __name__ == '__main__':
    unittest.main()
