# InterceptSuite Extensions

Community and official extension examples for [InterceptSuite](https://interceptsuite.com/) - a network interception and analysis tool.

## What are Extensions?

Extensions let you decode, display, and re-encode protocol-specific traffic intercepted by InterceptSuite. Each extension is a Python file that plugs into the InterceptSuite GUI and adds a dedicated tab showing human-readable data for a protocol.

## Available Extensions

| Extension | Protocol | Port(s) | Description |
|-----------|----------|---------|-------------|
| [postgresql](postgresql/) | PostgreSQL | 5432 | Decodes and re-encodes PostgreSQL wire protocol v3 messages |
| [mqtt](mqtt/) | MQTT | 1883, 8883 | Decodes and re-encodes MQTT 3.1.1 control packets |
| [mssql](mssql/) | Microsoft SQL Server (TDS) | 1433 | Decodes and re-encodes TDS PRELOGIN, LOGIN7 (incl. credentials), SQLBatch, RPC, and query result tokens |
| [dns](dns/) | DNS | 53 | Decodes and re-encodes DNS queries/responses (UDP and TCP-framed) |
| [http3](http3/) | HTTP/3 (QUIC) | 443 | Decodes HTTP/3 request and response streams to plain HTTP text (method, URL, headers via QPACK, body decompressed: gzip, deflate; br and zstd when the `brotli` / `zstandard` Python modules are installed) and re-encodes edits (QPACK headers, frame lengths, recompressed body, updated content-length). Headers that use the QPACK dynamic table are resolved from the encoder stream in the earlier packets of the connection |
| [java-rmi](java-rmi/) | Java RMI (JRMP) | 1099, and the port of each exported object | Decodes Java RMI calls and returns, and the Java serialization inside them, to JSON and re-encodes edits (lengths, handles, block sizes and class descriptors are worked out again). Shows where a stub points, so its host and port can be changed. Objects that use `Externalizable` without block mode cannot be read |


## Documentation

Full Extension API reference: https://interceptsuite.com/docs/interceptsuite/extension-api/

## Writing Your Own Extension

Each extension must contain a file with an `InterceptSuiteExtension` class:

```python
from InterceptSuite.Extensions.APIs.Logging import ExtensionLogger

class InterceptSuiteExtension:

    def register_interceptor_api(self, interceptor):
        interceptor.set_extension_name('My Extension')
        interceptor.set_extension_version('1.0.0')
        interceptor.AddDataViewerTab('My Tab', MyHandler())
        ExtensionLogger.Log('My Extension loaded')
```

The handler class passed to `AddDataViewerTab` must implement:

```python
class MyHandler:

    def should_show_tab(self, data) -> bool:
        # Return True if this extension applies to the intercepted packet
        ...

    def fetchdata(self, data) -> str:
        # Return decoded text to display in the tab
        ...

    def updatedata(self, data) -> str | None:
        # Return re-encoded raw bytes (as latin-1 string) when the user edits,
        # or None if nothing changed / edit is invalid
        ...
```

### `data` dictionary keys

| Key | Type | Description |
|-----|------|-------------|
| `raw_data` | `bytearray` | Raw intercepted bytes |
| `data` | `str` | Raw bytes as latin-1 string (fallback) |
| `edited_data` | `str` | Current editor content (only in `updatedata`) |
| `source_port` | `int` | Source port |
| `destination_port` | `int` | Destination port |
| `direction` | `str` | `"Client → Server"` or `"Server → Client"` |
| `connection_id` | `int` | The connection the packet belongs to (0 when there is none) |
| `packet_id` | `int` | The packet's number within the history |
| `stream_id` | `int` | The QUIC stream id as the client sees it, `-1` when the data is not QUIC |

### Reading other packets of the connection

Some protocols cannot be decoded from one packet alone, for example HTTP/3, where a request refers to table entries
that another packet on another stream inserted, sometimes just after the request. Call `get_packets` on the
interceptor object from `fetchdata`, `updatedata` or `should_show_tab`:

```python
packets = interceptor.get_packets()                       # both directions
requests = interceptor.get_packets(direction='client')    # or 'server'
```

It returns a list of dicts in `packet_id` order: every stored packet of the same connection, the ones before the packet
being shown, that packet itself and the ones after it. Each one has `packet_id`, `direction`, `forwarded_data`,
`captured_data`, `modified`, `dropped`, `timestamp`, `protocol` and `stream_id`.

- `forwarded_data` is what the other side received: the edited bytes if the packet was edited, empty if it was dropped.
  `captured_data` is what was captured before any edit. Both are byte arrays, so use `bytes(...)`.
- Skip packets with `dropped` set when you build state from them; the other side never got them.
- Only packets already stored in the history are returned. A packet held in Intercept is not stored yet, so there the
  list holds the packets stored so far and the held one is in `data`.
- In Replay the packets of the connection of the current tab are returned. Outside a call into your extension, or when
  the connection id is 0, there is nothing to return.
- Older versions of InterceptSuite do not have the function, so check with `hasattr(interceptor, 'get_packets')` if
  your extension should still load there.

## License

MIT
