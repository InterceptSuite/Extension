from InterceptSuite.Extensions.APIs.Logging import ExtensionLogger
import json
import math
import re
import struct

_LAT1 = 'latin-1'
_MAX_LINE = 100                  # a JSON value that fits in this many characters stays on one line


# ── JRMP, the Java RMI wire protocol ───────────────────────────────────────────────────────────────────────

_MAGIC = b'JRMI'
_STREAM_HEADER = b'\xac\xed\x00\x05'
_PROTOCOLS = {0x4B: 'stream', 0x4C: 'single-op', 0x4D: 'multiplex'}
_ACK, _NACK = 0x4E, 0x4F
_CALL, _RETURN, _PING, _PING_ACK, _DGC_ACK = 0x50, 0x51, 0x52, 0x53, 0x54
_RETURN_STATUS = {1: 'value', 2: 'exception'}
_BARE = {'ping': _PING, 'pingack': _PING_ACK, 'nack': _NACK}      # messages that are one byte
_BARE_NAMES = {code: name for name, code in _BARE.items()}
_CALL_HEADER = 34                # ObjID (22) + operation (4) + method hash (8)
_RETURN_HEADER = 15              # status (1) + UID (14)
_UID_SIZE = 14

# the first byte of every message, by the side that sends it
_CLIENT_STARTS = {0x00, _MAGIC[0], _CALL, _PING, _DGC_ACK}
_SERVER_STARTS = {_ACK, _NACK, _RETURN, _PING_ACK}


# ── Java object serialization ──────────────────────────────────────────────────────────────────────────────

(_TC_NULL, _TC_REFERENCE, _TC_CLASSDESC, _TC_OBJECT, _TC_STRING, _TC_ARRAY, _TC_CLASS, _TC_BLOCKDATA,
 _TC_ENDBLOCKDATA, _TC_RESET, _TC_BLOCKDATALONG, _TC_EXCEPTION, _TC_LONGSTRING, _TC_PROXYCLASSDESC,
 _TC_ENUM) = range(0x70, 0x7F)

_BASE_HANDLE = 0x7E0000
_SC_WRITE_METHOD, _SC_SERIALIZABLE, _SC_EXTERNALIZABLE, _SC_BLOCK_DATA, _SC_ENUM = 0x01, 0x02, 0x04, 0x08, 0x10
_FLAG_NAMES = (('WRITE_METHOD', _SC_WRITE_METHOD), ('SERIALIZABLE', _SC_SERIALIZABLE),
               ('EXTERNALIZABLE', _SC_EXTERNALIZABLE), ('BLOCK_DATA', _SC_BLOCK_DATA), ('ENUM', _SC_ENUM))

_PRIMITIVES = {'B': 'byte', 'C': 'char', 'D': 'double', 'F': 'float', 'I': 'int', 'J': 'long', 'S': 'short',
               'Z': 'boolean'}
_PRIMITIVE_CODES = {name: code for code, name in _PRIMITIVES.items()}
_STRUCT = {'B': '>b', 'C': '>H', 'D': '>d', 'F': '>f', 'I': '>i', 'J': '>q', 'S': '>h', 'Z': '>B'}

_REMOTE_OBJECT = 'java.rmi.server.RemoteObject'     # its annotation holds the endpoint a stub talks to
_REMOTE_REFS = ('UnicastRef', 'UnicastRef2')       # UnicastRef2 may carry a socket factory (SSL)

# Every class annotation in an RMI stream is the codebase, which is null unless java.rmi.server.codebase is set.
_RMI_ANNOTATION = [None]

_OBJID = re.compile(r'^(-?\d+)/(-?\d+):(-?\d+):(-?\d+)$')
_UID = re.compile(r'^(-?\d+):(-?\d+):(-?\d+)$')
_LONE_SURROGATE = re.compile('[\ud800-\udfff]')


class _Bad(Exception):
    """The bytes, or the edited text, are not valid."""


class _Short(_Bad):
    """The bytes end before the structure does."""


# ── text helpers ───────────────────────────────────────────────────────────────────────────────────────────

def _hex(data):
    return ' '.join('%02x' % b for b in data)


def _unhex(text):
    try:
        return bytes.fromhex(text)
    except (ValueError, TypeError):
        raise _Bad('invalid hex data')


def _mutf8_decode(data):
    """Modified UTF-8, the encoding of every string in a serialization stream, to a Python string."""
    units, i, n = [], 0, len(data)
    while i < n:
        c = data[i]
        if 0 < c < 0x80:
            units.append(c)
            i += 1
        elif c & 0xE0 == 0xC0 and i + 1 < n and data[i + 1] & 0xC0 == 0x80:
            unit = ((c & 0x1F) << 6) | (data[i + 1] & 0x3F)
            if 0 < unit < 0x80:
                raise _Bad('overlong string encoding')
            units.append(unit)
            i += 2
        elif c & 0xF0 == 0xE0 and i + 2 < n and data[i + 1] & 0xC0 == 0x80 and data[i + 2] & 0xC0 == 0x80:
            unit = ((c & 0x0F) << 12) | ((data[i + 1] & 0x3F) << 6) | (data[i + 2] & 0x3F)
            if unit < 0x800:
                raise _Bad('overlong string encoding')
            units.append(unit)
            i += 3
        else:
            raise _Bad('invalid modified UTF-8')
    return b''.join(struct.pack('>H', u) for u in units).decode('utf-16-be', 'surrogatepass')


def _mutf8_encode(text):
    out = bytearray()
    for (unit,) in struct.iter_unpack('>H', text.encode('utf-16-be', 'surrogatepass')):
        if 0 < unit < 0x80:
            out.append(unit)
        elif unit < 0x800:
            out += bytes((0xC0 | (unit >> 6), 0x80 | (unit & 0x3F)))
        else:
            out += bytes((0xE0 | (unit >> 12), 0x80 | ((unit >> 6) & 0x3F), 0x80 | (unit & 0x3F)))
    return bytes(out)


def _dumps(value):
    text = json.dumps(value, ensure_ascii=False)
    return _LONE_SURROGATE.sub(lambda m: '\\u%04x' % ord(m.group()), text)


def _pretty(value, indent=0):
    """JSON where whatever fits on one line stays on one line, and the rest is indented."""
    flat = _dumps(value)
    if not isinstance(value, (dict, list)) or len(flat) + 2 * indent <= _MAX_LINE:
        return flat
    pad = '  ' * (indent + 1)
    end = '\n' + '  ' * indent
    if isinstance(value, dict):
        body = [pad + _dumps(k) + ': ' + _pretty(v, indent + 1) for k, v in value.items()]
        return '{\n' + ',\n'.join(body) + end + '}'
    return '[\n' + ',\n'.join(pad + _pretty(v, indent + 1) for v in value) + end + ']'


def _parse_documents(text):
    decoder, pos, docs = json.JSONDecoder(), 0, []
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return docs
        doc, pos = decoder.raw_decode(text, pos)
        if not isinstance(doc, dict):
            raise _Bad('every message must be a JSON object')
        docs.append(doc)


def _float32(value):
    """The shortest decimal that is still the same 32-bit float."""
    for digits in range(1, 10):
        candidate = float('%.*g' % (digits, value))
        try:
            if struct.unpack('>f', struct.pack('>f', candidate))[0] == value:
                return candidate
        except OverflowError:                  # the shortest forms of the largest floats round past the maximum
            pass
    return value


def _signature_to_type(sig):
    dims = len(sig) - len(sig.lstrip('['))
    base = sig[dims:]
    if base in _PRIMITIVES:
        name = _PRIMITIVES[base]
    elif base.startswith('L') and base.endswith(';'):
        name = base[1:-1].replace('/', '.')
    else:
        raise _Bad('invalid field type %r' % sig)
    return name + '[]' * dims


def _type_to_signature(text):
    if not isinstance(text, str):
        raise _Bad('invalid field type %r' % (text,))
    base, dims = text, 0
    while base.endswith('[]'):
        base, dims = base[:-2], dims + 1
    if not base or '[' in base or ']' in base:
        raise _Bad('invalid field type %r' % text)
    return '[' * dims + (_PRIMITIVE_CODES.get(base) or 'L' + base.replace('.', '/') + ';')


def _flags_text(flags):
    names = [name for name, bit in _FLAG_NAMES if flags & bit]
    unknown = flags & ~sum(bit for _, bit in _FLAG_NAMES)
    if unknown or not names:
        names.append('0x%02x' % unknown)
    return '|'.join(names)


def _flags_value(text):
    bits, value = dict(_FLAG_NAMES), 0
    for token in str(text).split('|'):
        token = token.strip()
        try:
            value |= bits[token] if token in bits else int(token, 0)
        except ValueError:
            raise _Bad('invalid class flags %r' % text)
    return value & 0xFF


def _utf_bytes(text):
    if not isinstance(text, str):
        raise _Bad('a host must be text')
    data = _mutf8_encode(text)
    return _pack('>H', len(data)) + data


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _pack(fmt, *values):
    try:
        return struct.pack(fmt, *values)
    except struct.error:
        raise _Bad('%r does not fit in the field' % (values,))


def _object_id(data):
    return '%d/%d:%d:%d' % struct.unpack('>qiqh', data)


def _object_id_bytes(text):
    m = _OBJID.match(text) if isinstance(text, str) else None
    if not m:
        raise _Bad('object must look like 0/0:0:0')
    return _pack('>qiqh', *(int(g) for g in m.groups()))


def _uid(data):
    return '%d:%d:%d' % struct.unpack('>iqh', data)


def _uid_bytes(text):
    m = _UID.match(text) if isinstance(text, str) else None
    if not m:
        raise _Bad('uid must look like 0:0:0')
    return _pack('>iqh', *(int(g) for g in m.groups()))


def _hash_bytes(value):
    number = int(value, 16) if isinstance(value, str) else value
    if not _is_int(number) or not -(1 << 63) <= number < (1 << 64):
        raise _Bad('invalid method hash')
    return struct.pack('>Q', number & 0xFFFFFFFFFFFFFFFF)


# ── reading: bytes to JSON values ──────────────────────────────────────────────────────────────────────────

class _Node(dict):
    """A value of the stream that something can point to: a string, object, array, enum or class."""


class _Desc:
    """A class descriptor seen in the stream."""

    def __init__(self, name, key, flags=_SC_SERIALIZABLE):
        self.name = name
        self.key = key               # the name, made unique if the stream describes two classes with one name
        self.flags = flags
        self.fields = []             # (type code, name)
        self.super = None

    def chain(self):
        desc, chain = self, []
        while desc is not None:
            chain.append(desc)
            desc = desc.super
        return chain


class _TypeName:
    """The type of an object field. It takes a handle but is not a value anyone can point to."""

    def __init__(self, text):
        self.text = text


class _Reader:
    """Reads one serialization stream. A value that is pointed to later gets an "id" the pointers refer to."""

    def __init__(self, buf, pos):
        self.buf = buf
        self.pos = pos
        self.handles = []
        self.classes = []            # descriptors, in the order they first appear
        self.keys = set()

    # bytes

    def take(self, n):
        if n < 0 or self.pos + n > len(self.buf):
            raise _Short('the data ends inside a value')
        data = self.buf[self.pos:self.pos + n]
        self.pos += n
        return data

    def unpack(self, fmt):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def peek(self):
        if self.pos >= len(self.buf):
            raise _Short('the data ends inside a value')
        return self.buf[self.pos]

    def utf(self):
        return _mutf8_decode(self.take(self.unpack('>H')))

    def string(self, tc):
        return _mutf8_decode(self.take(self.unpack('>H' if tc == _TC_STRING else '>q')))

    # stream

    def stream_header(self):
        if self.take(4) != _STREAM_HEADER:
            raise _Bad('not a serialization stream')

    def first_block(self):
        tc = self.unpack('>B')
        if tc == _TC_BLOCKDATA:
            return self.take(self.unpack('>B'))
        if tc == _TC_BLOCKDATALONG:
            return self.take(self.unpack('>i'))
        raise _Bad('a call or return starts with a block of data')

    def contents(self):
        """Everything up to the end of the message: blocks of data and objects."""
        items = []
        while self.pos < len(self.buf) and _TC_NULL <= self.buf[self.pos] <= _TC_ENUM \
                and self.buf[self.pos] != _TC_ENDBLOCKDATA:
            items.append(self.content())
        return items

    def annotation(self):
        """Contents that end with TC_ENDBLOCKDATA."""
        items = []
        while self.peek() != _TC_ENDBLOCKDATA:
            items.append(self.content())
        self.pos += 1
        return items

    def content(self):
        tc = self.peek()
        if tc in (_TC_BLOCKDATA, _TC_BLOCKDATALONG):
            self.pos += 1
            return {'data': _hex(self.take(self.unpack('>B' if tc == _TC_BLOCKDATA else '>i')))}
        if tc == _TC_RESET:
            self.pos += 1
            self.handles = []
            return {'reset': True}
        if tc == _TC_EXCEPTION:
            self.pos += 1
            self.handles = []
            thrown = self.value()
            self.handles = []
            return {'exception': thrown}
        return self.value()

    # values

    def value(self):
        tc = self.unpack('>B')
        if tc == _TC_NULL:
            return None
        if tc == _TC_REFERENCE:
            return self.reference()
        if tc in (_TC_STRING, _TC_LONGSTRING):
            return self.new(_Node(string=self.string(tc)))
        if tc == _TC_OBJECT:
            return self.object()
        if tc == _TC_ARRAY:
            return self.array()
        if tc == _TC_ENUM:
            node = self.new(_Node(enum=self.descriptor(required=True).key))
            node['name'] = self.value()
            return node
        if tc == _TC_CLASS:
            return self.new(_Node(classObject=self.descriptor(required=True).key))
        raise _Bad('unexpected byte 0x%02x in a value' % tc)

    def new(self, node):
        self.handles.append(node)
        return node

    def target(self):
        index = self.unpack('>i') - _BASE_HANDLE
        if not 0 <= index < len(self.handles):
            raise _Bad('reference to a value that does not exist')
        return index, self.handles[index]

    def reference(self):
        index, node = self.target()
        if not isinstance(node, _Node):
            raise _Bad('reference to something that is not a value')
        node['id'] = index
        return {'ref': index}

    def object(self):
        desc = self.descriptor(required=True)
        node = self.new(_Node({'class': desc.key}))
        levels = [self.level(d) for d in reversed(desc.chain())][::-1]       # the object's own class first
        node.update(levels[0])
        nested = None
        for level in reversed(levels[1:]):
            level = dict(level)
            if nested:
                level['super'] = nested
            nested = level or None
        if nested:
            node['super'] = nested
        return node

    def level(self, desc):
        """What one class in the hierarchy wrote."""
        out = {}
        if desc.flags & _SC_EXTERNALIZABLE:
            if not desc.flags & _SC_BLOCK_DATA:
                raise _Bad('externalizable data without block mode cannot be read')
            items = self.annotation()
        elif desc.flags & _SC_SERIALIZABLE:
            fields = {name: self.field(code) for code, name in desc.fields}
            if fields:
                out['fields'] = fields
            items = self.annotation() if desc.flags & _SC_WRITE_METHOD else []
        else:
            raise _Bad('a class that is not serializable')
        if desc.name == _REMOTE_OBJECT:
            items = _remote_decode(items)
        if items:
            out['annotation'] = items
        return out

    def field(self, code):
        return self.value() if code in 'L[' else self.primitive(code)

    def primitive(self, code):
        raw = self.take(struct.calcsize(_STRUCT[code]))
        value = struct.unpack(_STRUCT[code], raw)[0]
        if code == 'C':
            return chr(value)
        if code == 'Z':
            return value != 0
        if code in 'FD':
            if not math.isfinite(value):
                return '0x' + raw.hex()                # NaN and infinity keep their exact bits
            return _float32(value) if code == 'F' else value
        return value

    def array(self):
        desc = self.descriptor(required=True)
        if not desc.name.startswith('['):
            raise _Bad('an array whose class is not an array class')
        node = self.new(_Node({'class': desc.key}))
        size = self.unpack('>i')
        code = desc.name[1]
        if code == 'B':
            node['bytes'] = _hex(self.take(size))
        elif code in _PRIMITIVES:
            node['values'] = [self.primitive(code) for _ in range(size)]
        else:
            node['values'] = [self.value() for _ in range(size)]
        return node

    # class descriptors

    def descriptor(self, required=False):
        tc = self.unpack('>B')
        if tc == _TC_NULL and not required:
            return None
        if tc == _TC_REFERENCE:
            _, desc = self.target()
            if not isinstance(desc, _Desc):
                raise _Bad('reference to something that is not a class')
            return desc
        if tc == _TC_CLASSDESC:
            return self.class_descriptor()
        if tc == _TC_PROXYCLASSDESC:
            return self.proxy_descriptor()
        raise _Bad('unexpected byte 0x%02x in a class descriptor' % tc)

    def unique_key(self, name):
        key = name if name not in self.keys else '%s#%d' % (name, len(self.handles))
        self.keys.add(key)
        return key

    def class_descriptor(self):
        name = self.utf()
        uid = self.unpack('>q')
        flags = self.unpack('>B')
        desc = _Desc(name, self.unique_key(name), flags)
        entry = {'name': name, 'uid': uid}
        self.register(desc, entry, name)
        if flags != _SC_SERIALIZABLE:
            entry['flags'] = _flags_text(flags)
        fields = []
        for _ in range(self.unpack('>H')):
            code = chr(self.unpack('>B'))
            field_name = self.utf()
            if code in 'L[':
                sig = self.type_name()
                code = sig[0]
                fields.append('%s %s' % (_signature_to_type(sig), field_name))
            elif code in _PRIMITIVES:
                fields.append('%s %s' % (_PRIMITIVES[code], field_name))
            else:
                raise _Bad('invalid field type code')
            desc.fields.append((code, field_name))
        if fields:
            entry['fields'] = fields
        self.finish(desc, entry)
        return desc

    def proxy_descriptor(self):
        interfaces = [self.utf() for _ in range(self.unpack('>i'))]
        name = 'proxy(%s)' % ','.join(interfaces)
        desc = _Desc(name, self.unique_key(name))
        entry = {'proxy': interfaces}
        self.register(desc, entry, name)
        self.finish(desc, entry)
        return desc

    def register(self, desc, entry, name):
        if desc.key != name:
            entry['key'] = desc.key
        self.handles.append(desc)
        self.classes.append(entry)

    def finish(self, desc, entry):
        items = self.annotation()
        if items != _RMI_ANNOTATION:
            entry['annotation'] = items
        desc.super = self.descriptor()
        if desc.super is not None:
            entry['super'] = desc.super.key

    def type_name(self):
        tc = self.unpack('>B')
        if tc in (_TC_STRING, _TC_LONGSTRING):
            name = _TypeName(self.string(tc))
            self.handles.append(name)
        elif tc == _TC_REFERENCE:
            _, name = self.target()
            if not isinstance(name, _TypeName):
                raise _Bad('a field type that is not a type name')
        else:
            raise _Bad('invalid field type')
        return name.text

    # result

    def finish_message(self, message):
        if self.classes:
            message['classes'] = self.classes
        return _tidy(message)


def _tidy(value):
    """Plain strings where nothing points at them, and "id" first where something does."""
    if isinstance(value, list):
        return [_tidy(v) for v in value]
    if isinstance(value, _Node):
        if 'string' in value and 'id' not in value:
            return value['string']
        out = {'id': value['id']} if 'id' in value else {}
        out.update((k, _tidy(v)) for k, v in value.items() if k != 'id')
        return out
    if isinstance(value, dict):
        return {k: _tidy(v) for k, v in value.items()}
    return value


# ── writing: JSON values back to bytes ─────────────────────────────────────────────────────────────────────

def _class_key(spec):
    if not isinstance(spec, dict):
        raise _Bad('a class description must be an object')
    if spec.get('key'):
        return spec['key']
    if 'proxy' in spec:
        return 'proxy(%s)' % ','.join(spec['proxy'])
    if not isinstance(spec.get('name'), str):
        raise _Bad('a class description needs a name')
    return spec['name']


class _Writer:
    """Writes one serialization stream. Handles, lengths, counts and block sizes are worked out here, so an edit
    that makes a string longer or removes an object still produces a valid stream."""

    def __init__(self, classes):
        self.specs = {}
        for spec in classes or []:
            key = _class_key(spec)
            if key in self.specs:
                raise _Bad('class %s is described twice' % key)
            self.specs[key] = spec
        self.out = bytearray()
        self.forget()

    def forget(self):
        self.next = 0
        self.labels = {}             # id in the text -> handle
        self.descs = {}              # class key -> handle
        self.types = {}              # field type -> handle

    # bytes

    def tc(self, tc):
        self.out.append(tc)

    def pack(self, fmt, value):
        self.out += _pack(fmt, value)

    def utf(self, text):
        data = _mutf8_encode(text)
        self.pack('>H', len(data))
        self.out += data

    def assign(self, node=None):
        handle, self.next = self.next, self.next + 1
        if isinstance(node, dict) and 'id' in node:
            label = node['id']
            if not _is_int(label) or label in self.labels:
                raise _Bad('id %r is not a unique number' % (label,))
            self.labels[label] = handle
        return handle

    def back_reference(self, handle):
        self.tc(_TC_REFERENCE)
        self.pack('>i', _BASE_HANDLE + handle)

    # stream

    def stream(self, first_block, items):
        self.out += _STREAM_HEADER
        self.block(first_block)
        self.contents(items)
        return bytes(self.out)

    def block(self, data):
        if len(data) <= 0xFF:
            self.tc(_TC_BLOCKDATA)
            self.out.append(len(data))
        else:
            self.tc(_TC_BLOCKDATALONG)
            self.pack('>i', len(data))
        self.out += data

    def contents(self, items):
        if not isinstance(items, list):
            raise _Bad('expected a list')
        for item in items:
            self.content(item)

    def annotation(self, items):
        self.contents(items)
        self.tc(_TC_ENDBLOCKDATA)

    def content(self, item):
        if isinstance(item, dict) and 'data' in item:
            self.block(_unhex(item['data']))
        elif isinstance(item, dict) and 'reset' in item:
            self.tc(_TC_RESET)
            self.forget()
        elif isinstance(item, dict) and 'exception' in item:
            self.tc(_TC_EXCEPTION)
            self.forget()
            self.value(item['exception'])
            self.forget()
        else:
            self.value(item)

    # values

    def value(self, value):
        if value is None:
            self.tc(_TC_NULL)
        elif isinstance(value, str):
            self.string(value, None)
        elif isinstance(value, dict):
            self.node(value)
        else:
            raise _Bad('unexpected value %r' % (value,))

    def node(self, node):
        if 'ref' in node:
            if node['ref'] not in self.labels:
                raise _Bad('ref %r points to a value that has no id, or that comes later' % (node['ref'],))
            self.back_reference(self.labels[node['ref']])
        elif 'string' in node:
            if not isinstance(node['string'], str):
                raise _Bad('a string must be text')
            self.string(node['string'], node)
        elif 'enum' in node:
            self.tc(_TC_ENUM)
            self.descriptor(node['enum'])
            self.assign(node)
            if 'name' not in node:
                raise _Bad('an enum value needs a name')
            self.value(node['name'])
        elif 'classObject' in node:
            self.tc(_TC_CLASS)
            self.descriptor(node['classObject'])
            self.assign(node)
        elif 'class' in node:
            if self.spec(node['class']).get('name', '').startswith('['):
                self.array(node)
            else:
                self.object(node)
        else:
            raise _Bad('an object needs a "class", or "ref", "string", "enum" or "classObject"')

    def string(self, text, node):
        data = _mutf8_encode(text)
        if len(data) <= 0xFFFF:
            self.tc(_TC_STRING)
            self.pack('>H', len(data))
        else:
            self.tc(_TC_LONGSTRING)
            self.pack('>q', len(data))
        self.assign(node)
        self.out += data

    def object(self, node):
        chain = self.chain(node['class'])
        self.tc(_TC_OBJECT)
        self.descriptor(node['class'])
        self.assign(node)
        levels, level = [], node
        for _ in chain:
            if not isinstance(level, dict):
                raise _Bad('"super" must be an object')
            levels.append(level)
            level = level.get('super') or {}
        if level:
            raise _Bad('"super" holds data for a class that does not exist')
        for key, level in reversed(list(zip(chain, levels))):
            self.level(key, level)

    def level(self, key, level):
        spec = self.spec(key)
        flags = self.flags(spec)
        fields = self.fields(spec)
        items = level.get('annotation', [])
        if spec.get('name') == _REMOTE_OBJECT:
            items = _remote_encode(items)
        if flags & _SC_EXTERNALIZABLE:
            if not flags & _SC_BLOCK_DATA:
                raise _Bad('%s is externalizable without block mode' % key)
            self.annotation(items)
        elif flags & _SC_SERIALIZABLE:
            values = level.get('fields', {})
            if not isinstance(values, dict) or set(values) != {name for _, name, _ in fields}:
                raise _Bad('the fields of %s must be %s' % (key, ', '.join(name for _, name, _ in fields) or 'none'))
            for code, name, _ in fields:
                self.field(code, values[name])
            if flags & _SC_WRITE_METHOD:
                self.annotation(items)
            elif level.get('annotation'):
                raise _Bad('%s has no write method, so it has no annotation' % key)
        else:
            raise _Bad('%s is not serializable' % key)

    def array(self, node):
        key = node['class']
        code = self.spec(key)['name'][1:2]
        self.tc(_TC_ARRAY)
        self.descriptor(key)
        self.assign(node)
        if code == 'B' and 'bytes' in node:
            data = _unhex(node['bytes'])
            self.pack('>i', len(data))
            self.out += data
            return
        values = node.get('values')
        if not isinstance(values, list):
            raise _Bad('an array needs "values"' + (' or "bytes"' if code == 'B' else ''))
        self.pack('>i', len(values))
        for value in values:
            self.field(code, value)

    def field(self, code, value):
        if code in 'L[':
            self.value(value)
        else:
            self.out += self.primitive(code, value)

    def primitive(self, code, value):
        if code == 'Z':
            if not isinstance(value, bool):
                raise _Bad('a boolean must be true or false')
            return b'\x01' if value else b'\x00'
        if code == 'C':
            raw = value.encode('utf-16-be', 'surrogatepass') if isinstance(value, str) else b''
            if len(raw) != 2:
                raise _Bad('a char must be a single character')
            return raw
        if code in 'FD':
            size = 4 if code == 'F' else 8
            if isinstance(value, str) and value.startswith('0x') and len(_unhex(value[2:])) == size:
                return _unhex(value[2:])
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise _Bad('a %s must be a number' % _PRIMITIVES[code])
            return _pack(_STRUCT[code], float(value))
        if not _is_int(value):
            raise _Bad('a %s must be a whole number' % _PRIMITIVES[code])
        return _pack(_STRUCT[code], value)

    # class descriptors

    def spec(self, key):
        if key not in self.specs:
            raise _Bad('class %r is not described in "classes"' % (key,))
        return self.specs[key]

    def chain(self, key):
        chain = []
        while key is not None:
            if key in chain:
                raise _Bad('class %s is its own superclass' % key)
            chain.append(key)
            key = self.spec(key).get('super')
        return chain

    def flags(self, spec):
        return _SC_SERIALIZABLE if 'proxy' in spec else _flags_value(spec.get('flags', 'SERIALIZABLE'))

    def fields(self, spec):
        """(type code, name, signature) of every field, in the order they are written."""
        out = []
        for text in spec.get('fields', []):
            parts = text.split() if isinstance(text, str) else []
            if len(parts) != 2:
                raise _Bad('a field must look like "int count"')
            sig = _type_to_signature(parts[0])
            out.append((sig[0] if sig[0] in 'L[' else sig, parts[1], sig))
        return out

    def descriptor(self, key):
        if key is None:
            self.tc(_TC_NULL)
            return
        if key in self.descs:
            self.back_reference(self.descs[key])
            return
        spec = self.spec(key)
        if 'proxy' in spec:
            self.tc(_TC_PROXYCLASSDESC)
            self.descs[key] = self.assign()
            self.pack('>i', len(spec['proxy']))
            for name in spec['proxy']:
                self.utf(name)
        else:
            self.tc(_TC_CLASSDESC)
            self.utf(spec['name'])
            self.pack('>q', spec.get('uid', 0))
            self.descs[key] = self.assign()
            self.pack('>B', self.flags(spec))
            fields = self.fields(spec)
            self.pack('>H', len(fields))
            for code, name, sig in fields:
                self.out.append(ord(code))
                self.utf(name)
                if code in 'L[':
                    self.type_name(sig)
        self.annotation(spec.get('annotation', _RMI_ANNOTATION))
        self.descriptor(spec.get('super'))

    def type_name(self, sig):
        if sig in self.types:
            self.back_reference(self.types[sig])
            return
        self.tc(_TC_STRING)
        self.utf(sig)
        self.types[sig] = self.assign()


# ── remote references: the endpoint inside a stub ───────────────────────────────────────────────────────────

def _remote_decode(items):
    """Shows where a stub points (host, port, object) as fields instead of a block of bytes. A reference that does
    not have the usual layout is left as the block it is."""
    if not items or not isinstance(items[0], dict) or 'data' not in items[0]:
        return items
    head = _Reader(_unhex(items[0]['data']), 0)
    try:
        kind = head.utf()
        if kind not in _REMOTE_REFS:
            return items
        with_factory = kind == 'UnicastRef2' and head.unpack('>B') == 1
        item = {'remote': kind, 'host': head.utf(), 'port': head.unpack('>i')}
        used = 1
        if with_factory:
            if head.pos != len(head.buf) or len(items) < 3 or not isinstance(items[2], dict) or 'data' not in items[2]:
                return items
            item['factory'] = items[1]
            tail, used = _unhex(items[2]['data']), 3
        else:
            tail = head.buf[head.pos:]
        if len(tail) != 23:
            return items
    except _Bad:
        return items
    item['object'] = _object_id(tail[:22])
    item['resultStream'] = tail[22] != 0
    return [item] + items[used:]


def _remote_encode(items):
    """The blocks of bytes behind the fields _remote_decode shows."""
    out = []
    for item in items:
        if not isinstance(item, dict) or 'remote' not in item:
            out.append(item)
            continue
        if item['remote'] not in _REMOTE_REFS:
            raise _Bad('a remote reference is UnicastRef or UnicastRef2')
        with_factory = 'factory' in item
        if with_factory and item['remote'] != 'UnicastRef2':
            raise _Bad('only UnicastRef2 has a socket factory')
        head = _utf_bytes(item['remote'])
        if item['remote'] == 'UnicastRef2':
            head += bytes([1 if with_factory else 0])
        head += _utf_bytes(item.get('host')) + _pack('>i', item.get('port'))
        tail = _object_id_bytes(item.get('object')) + (b'\x01' if item.get('resultStream') else b'\x00')
        if with_factory:
            out += [{'data': _hex(head)}, item['factory'], {'data': _hex(tail)}]
        else:
            out.append({'data': _hex(head + tail)})
    return out


# ── messages ───────────────────────────────────────────────────────────────────────────────────────────────

def _read_message(buf, pos):
    """The JRMP message that starts at buf[pos], as (model, end). _Short when the bytes end first, _Bad when
    they are not RMI."""
    kind = buf[pos]
    r = _Reader(buf, pos + 1)
    if kind == _MAGIC[0]:
        r.pos = pos
        if r.take(4) != _MAGIC:
            raise _Bad('not RMI')
        version, protocol = r.unpack('>H'), r.unpack('>B')
        return {'type': 'header', 'version': version, 'protocol': _PROTOCOLS.get(protocol, protocol)}, r.pos
    if kind == 0x00:
        r.pos = pos
        return _endpoint('endpoint', r)
    if kind == _ACK:
        return _endpoint('ack', r)
    if kind in _BARE_NAMES:
        return {'type': _BARE_NAMES[kind]}, r.pos
    if kind == _DGC_ACK:
        return {'type': 'dgcack', 'uid': _uid(r.take(_UID_SIZE))}, r.pos
    if kind in (_CALL, _RETURN):
        return _read_stream_message(kind, r), r.pos
    raise _Bad('not RMI')


def _endpoint(kind, r):
    host = r.utf()
    if not host.isprintable() or not host.isascii():
        raise _Bad('not a host name')
    return {'type': kind, 'host': host, 'port': r.unpack('>i')}, r.pos


def _read_stream_message(kind, r):
    r.stream_header()
    first = r.first_block()
    if kind == _CALL:
        if len(first) < _CALL_HEADER:
            raise _Bad('a call header is %d bytes' % _CALL_HEADER)
        number, operation, method = first[:22], struct.unpack('>i', first[22:26])[0], first[26:34]
        message = {'type': 'call', 'object': _object_id(number), 'op': operation,
                   'hash': '0x' + method.hex()}
        rest, key = first[_CALL_HEADER:], 'args'
    else:
        if len(first) < _RETURN_HEADER:
            raise _Bad('a return header is %d bytes' % _RETURN_HEADER)
        message = {'type': 'return', 'status': _RETURN_STATUS.get(first[0], first[0]),
                   'uid': _uid(first[1:_RETURN_HEADER])}
        rest, key = first[_RETURN_HEADER:], 'result'
    if rest:
        message['data'] = _hex(rest)
    message[key] = r.contents()
    return r.finish_message(message)


def _encode_message(message):
    kind = message.get('type')
    if kind == 'header':
        protocol = message.get('protocol')
        ids = {name: code for code, name in _PROTOCOLS.items()}
        code = ids.get(protocol, protocol)
        return _MAGIC + _pack('>H', message.get('version')) + _pack('>B', code)
    if kind in _BARE:
        return bytes([_BARE[kind]])
    if kind in ('ack', 'endpoint'):
        prefix = bytes([_ACK]) if kind == 'ack' else b''
        return prefix + _utf_bytes(message.get('host')) + _pack('>i', message.get('port'))
    if kind == 'dgcack':
        return bytes([_DGC_ACK]) + _uid_bytes(message.get('uid'))
    if kind == 'call':
        first = _object_id_bytes(message.get('object')) + _pack('>i', message.get('op')) \
            + _hash_bytes(message.get('hash'))
        lead, items = bytes([_CALL]), message.get('args', [])
    elif kind == 'return':
        status = message.get('status')
        codes = {name: code for code, name in _RETURN_STATUS.items()}
        first = _pack('>B', codes.get(status, status)) + _uid_bytes(message.get('uid'))
        lead, items = bytes([_RETURN]), message.get('result', [])
    else:
        raise _Bad('unknown message type %r' % (kind,))
    first += _unhex(message['data']) if 'data' in message else b''
    return lead + _Writer(message.get('classes')).stream(first, items)


def _locate(buf, start, end):
    """The messages that overlap buf[start:end], as (begin, finish, model). None when the bytes there are not
    whole RMI messages."""
    messages, pos = [], 0
    while pos < end:
        try:
            model, finish = _read_message(buf, pos)
        except _Bad:
            return None
        if finish > start:
            messages.append((pos, finish, model))
        pos = finish
    return messages or None


# ── extension handler ──────────────────────────────────────────────────────────────────────────────────────

class _RMIHandler:

    def __init__(self, api=None):
        self._api = api

    def _raw(self, data):
        try:
            arr = data.get('raw_data')
            if arr is not None:
                raw = bytes(arr)
                if raw:
                    return raw
        except Exception:
            pass
        try:
            return data.get('data', '').encode(_LAT1)
        except Exception:
            return b''

    def _side(self, data):
        return 'client' if str(data.get('direction', '')).startswith('Client') else 'server'

    def _packets(self, data):
        if self._api is None or not hasattr(self._api, 'get_packets'):
            return []
        try:
            return list(self._api.get_packets(self._side(data)))
        except Exception:
            return []

    def _stream(self, data, raw):
        """(bytes, start): everything this side sent on the connection, and where this packet begins in it. A
        message can be bigger than one packet, and where one ends is only known from the bytes that follow."""
        shown = data.get('packet_id') or 0
        packets = self._packets(data) if shown else []
        if not packets:
            return raw, 0
        parts = {}
        for p in packets:
            if not p['dropped']:
                parts[p['packet_id']] = bytes(p['forwarded_data']) or bytes(p['captured_data'])
        parts[shown] = raw
        ordered = sorted(parts)
        return b''.join(parts[i] for i in ordered), sum(len(parts[i]) for i in ordered if i < shown)

    def _frame(self, data):
        """(raw, messages, start): the packet, the messages it belongs to as (begin, finish, model), and where the
        packet begins in the stream those offsets refer to."""
        raw = self._raw(data)
        starts = _CLIENT_STARTS if self._side(data) == 'client' else _SERVER_STARTS
        stream, start = self._stream(data, raw)
        for buf, offset in ((stream, start), (raw, 0)):
            if buf[:1] and buf[0] in starts:
                messages = _locate(buf, offset, offset + len(raw))
                if messages:
                    return raw, messages, offset
        return raw, None, 0

    def should_show_tab(self, data):
        try:
            return self._frame(data)[1] is not None
        except Exception:
            return False

    def fetchdata(self, data):
        try:
            messages = self._frame(data)[1]
        except Exception:
            return ''
        return '\n\n'.join(_pretty(model) for _, _, model in messages or [])

    def updatedata(self, data):
        edited = data.get('edited_data', '')
        if not edited or not edited.strip():
            return None
        try:
            raw, messages, start = self._frame(data)
            if not messages or messages[0][0] != start or messages[-1][1] != start + len(raw):
                return None                      # the packet holds only part of a message, which cannot be resized
            new = b''.join(_encode_message(m) for m in _parse_documents(edited))
        except Exception:
            return None                          # never send half-built bytes
        return new.decode(_LAT1) if new != raw else None


class InterceptSuiteExtension:

    def register_interceptor_api(self, interceptor):
        interceptor.set_extension_name('Java RMI Decoder')
        interceptor.set_extension_version('1.0.0')
        interceptor.AddDataViewerTab('Java RMI', _RMIHandler(interceptor))
        ExtensionLogger.Log('Java RMI Decoder loaded')
