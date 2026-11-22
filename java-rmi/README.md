# Java RMI

Decodes Java RMI traffic (the JRMP protocol, over plain TCP or after InterceptSuite has removed TLS) into JSON, and
re-encodes the JSON when it is edited. It uses only the Python standard library.

Every message is one JSON object. Messages in the same packet are separated by a blank line.

```json
{"type": "call", "object": "0/0:0:0", "op": 2, "hash": "0x44154dc9d4e63bdf", "args": ["AuthService"]}
```

| `type` | Fields |
|---|---|
| `header`, `ack`, `endpoint`, `nack`, `ping`, `pingack`, `dgcack` | the connection handshake and the keep-alive messages |
| `call` | `object` (`number/unique:time:count`), `op`, `hash`, the Java arguments in `args`, and `data` for primitive arguments that come first |
| `return` | `status` (`value` or `exception`), `uid`, the Java result in `result`, and `data` for a primitive result |

## Java values

| JSON | Java |
|---|---|
| `null`, `"text"`, numbers, `true` | null, a `String`, a number field, a `boolean` field |
| `{"class": "pkg.Name", "fields": {...}}` | an object. `super` holds the same for its superclass, `annotation` the data a class writes itself |
| `{"class": "[I", "values": [1, 2]}`, `{"class": "[B", "bytes": "00 ff"}` | arrays |
| `{"enum": "pkg.Color", "name": "RED"}`, `{"classObject": "pkg.Name"}` | an enum constant, a `Class` |
| `{"data": "00 00 00 2a"}` | a block of primitive data. Its length is worked out again |
| `{"id": 3, "string": "x"}` and `{"ref": 3}` | a value that is used twice, and the pointer to it |
| `{"remote": "UnicastRef", "host": "10.0.0.5", "port": 1099, "object": "...", "resultStream": false}` | where a stub points. `UnicastRef2` may also have a `factory` (SSL) |

The classes used are described once, in `classes`, after the values: `name`, `uid`, `fields` (`"int count"`), `flags`
(left out for a plain serializable class), `super`, and `annotation` (left out when it is the usual RMI one, `[null]`).

## Editing

Change any value and the message is encoded again: string lengths, array sizes, block sizes, the handle numbers that
pointers use, and the class descriptors are all recalculated. Things that work:

* change a string, a number, a boolean, an enum or an array; add or remove array elements
* change `host` and `port` of a stub to send the client's next calls somewhere else, for example through a proxy
* replace a `{"ref": ...}` by a value of its own, or the other way round
* change `object`, `op` and `hash` of a call

An edit that does not make a valid stream (a missing field, a number that does not fit its type, a `ref` that points to
nothing) is dropped instead of sending broken bytes.

## Limits

* `Externalizable` objects that RMI writes without block mode have no length or end marker, so only their own class
  can read them. The tab is not shown for a message that contains one; the Raw and Hex tabs still work.
* A message that is split over several packets is shown in each of them, using the other packets of the connection, but
  can only be edited when the packet holds whole messages.
