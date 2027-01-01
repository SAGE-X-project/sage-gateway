# Claude Code

Claude Code reaches remote MCP servers over HTTP. Run the signing gateway
locally and register its address as the MCP server.

1. Start the client gateway with the agent's key:

   ```bash
   sage-gateway client -listen 127.0.0.1:8080 \
     -upstream https://mcp.example.com:8443 \
     -peer-did did:sage:ethereum:0x2222… \
     -network ~/.sage/network.json -did did:sage:ethereum:0x1111… \
     -storage-dir ~/.sage/keys -passphrase-file ~/.sage/passphrase
   ```

2. Register the local endpoint:

   ```bash
   claude mcp add --transport http tools http://127.0.0.1:8080/mcp
   ```

   Use `127.0.0.1` or `localhost`; the gateway refuses other names.

3. On the server side, the operator runs `sage-gateway serve` in front of
   the MCP server as `did:sage:ethereum:0x2222…`, with a network file that
   names the same registry. If `SAGE_TRUSTED_AGENTS` is set there, it has to
   list `did:sage:ethereum:0x1111…`.

Every tool call is then signed with the agent's key and every result is
verified against the server's key. An unsigned or replayed call is refused
with 401 before it reaches the MCP server, and a result that the server did not
sign is a 502 for Claude Code. There is no event stream for `GET`, so messages
that the server sends on its own do not arrive.
