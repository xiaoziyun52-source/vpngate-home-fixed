// vpngate-front: VLESS over WebSocket + TLS front for VPN Gate OpenVPN nodes.
//
// Traffic shape:
//   Mihomo (FRONT proxy, dialer-proxy for the OpenVPN node)
//     -> VLESS / WebSocket / TLS to this Cloudflare Worker
//     -> plain TCP (cloudflare:sockets connect()) to the VPN Gate node
//        running OpenVPN over TCP.
//
// SECURITY: the UUID below IS the password. Anyone who learns it can use
// this Worker as an open TCP proxy under your Cloudflare account. Treat it
// like a credential: never commit the deployed copy, never share the FRONT
// Mihomo fragment, and rotate the UUID (redeploy) if it may have leaked.
//
// LIMITATION: only VLESS command TCP (=1) is accepted. UDP (=2) and MUX (=3)
// are rejected, so only OpenVPN-over-TCP nodes can sit behind this front;
// UDP OpenVPN nodes cannot be used through it.
//
// The deploy script (scripts/deploy_worker.py) substitutes the UUID
// placeholder below with a real UUID at upload time. Do not edit a real
// UUID into this template.

import { connect } from 'cloudflare:sockets';

const UUID = '__FRONT_UUID__';

const UUID_RE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function isValidUuid(value) {
  return typeof value === 'string' && UUID_RE.test(value);
}

// 16 raw bytes of the configured UUID, for comparison with the VLESS header.
function uuidToBytes(value) {
  const hex = value.replaceAll('-', '');
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

// Early data (Mihomo ws-opts path "/?ed=2048") carries the first VLESS packet
// base64url-encoded in the Sec-WebSocket-Protocol header.
function base64UrlToBytes(value) {
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

class VlessError extends Error {
  constructor(message, closeCode = 1008) {
    super(message);
    this.closeCode = closeCode;
  }
}

// Parse a VLESS request header from the front of `buffer`.
// Returns null when more bytes are needed (header split across WS messages),
// throws VlessError on anything invalid, otherwise:
//   { version, hostname, port, headerLength }
// Layout: version(1) uuid(16) addonsLen(1) addons(n) command(1)
//         port(2, big-endian) addrType(1) address(variable) payload...
function parseVlessHeader(buffer, expectedUuidBytes) {
  if (buffer.length < 18) return null;

  const version = buffer[0];

  for (let i = 0; i < 16; i += 1) {
    if (buffer[1 + i] !== expectedUuidBytes[i]) {
      throw new VlessError('invalid UUID');
    }
  }

  const addonsLength = buffer[17];
  let offset = 18 + addonsLength;
  if (buffer.length < offset + 1) return null;

  const command = buffer[offset];
  offset += 1;
  if (command !== 1) {
    // 1 = TCP only. UDP/MUX are not supported by this front (see header).
    throw new VlessError(`unsupported VLESS command ${command} (TCP only)`);
  }

  if (buffer.length < offset + 3) return null;
  const port = (buffer[offset] << 8) | buffer[offset + 1];
  const addrType = buffer[offset + 2];
  offset += 3;
  if (port === 0) {
    throw new VlessError('invalid target port 0');
  }

  let hostname;
  if (addrType === 1) {
    // IPv4
    if (buffer.length < offset + 4) return null;
    hostname = Array.from(buffer.slice(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    // Domain name, length-prefixed
    if (buffer.length < offset + 1) return null;
    const nameLength = buffer[offset];
    offset += 1;
    if (nameLength === 0) {
      throw new VlessError('empty target domain');
    }
    if (buffer.length < offset + nameLength) return null;
    hostname = new TextDecoder().decode(buffer.slice(offset, offset + nameLength));
    offset += nameLength;
  } else if (addrType === 3) {
    // IPv6, 16 raw bytes; uncompressed form is fine for connect().
    if (buffer.length < offset + 16) return null;
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((buffer[offset + i] << 8) | buffer[offset + i + 1]).toString(16));
    }
    hostname = groups.join(':');
    offset += 16;
  } else {
    throw new VlessError(`unsupported address type ${addrType}`);
  }

  return { version, hostname, port, headerLength: offset };
}

function concatBytes(chunks, totalLength) {
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

// One WebSocket session: read the VLESS header, dial the target over TCP,
// then pump bytes in both directions until either side closes.
async function handleSession(webSocket, earlyData) {
  const expectedUuidBytes = uuidToBytes(UUID);

  // Incoming WS messages as a byte stream. Cloudflare WebSockets cannot be
  // paused, so a flooding client can grow this queue; the socket writer
  // below still applies backpressure to how fast we drain it.
  let streamController;
  const incoming = new ReadableStream({
    start(controller) {
      streamController = controller;
    },
  });
  let incomingClosed = false;
  const closeIncoming = () => {
    if (!incomingClosed) {
      incomingClosed = true;
      try {
        streamController.close();
      } catch {
        // Already closed/errored; nothing to do.
      }
    }
  };

  if (earlyData && earlyData.length > 0) {
    streamController.enqueue(earlyData);
  }

  let remoteReader = null;
  webSocket.addEventListener('message', (event) => {
    if (incomingClosed) return;
    const { data } = event;
    if (data instanceof ArrayBuffer) {
      streamController.enqueue(new Uint8Array(data));
    } else if (ArrayBuffer.isView(data)) {
      streamController.enqueue(
        new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
      );
    } else if (typeof data === 'string') {
      streamController.enqueue(new TextEncoder().encode(data));
    }
    // Blob payloads are not expected: binaryType is set to 'arraybuffer'.
  });
  webSocket.addEventListener('close', () => {
    closeIncoming();
    // Client went away: stop reading from the target so the session ends
    // even if the target would otherwise keep the connection open.
    if (remoteReader) {
      remoteReader.cancel().catch(() => {});
    }
  });
  webSocket.addEventListener('error', () => {
    closeIncoming();
    if (remoteReader) {
      remoteReader.cancel().catch(() => {});
    }
  });

  const incomingReader = incoming.getReader();

  // Accumulate bytes until the full VLESS header has arrived; whatever
  // follows it in the same chunk(s) is the first payload for the target.
  const headerChunks = [];
  let headerBytes = 0;
  let header = null;
  let firstPayload = new Uint8Array(0);
  while (!header) {
    const { done, value } = await incomingReader.read();
    if (done) {
      throw new VlessError('connection closed before VLESS header completed');
    }
    headerChunks.push(value);
    headerBytes += value.length;
    const buffered = concatBytes(headerChunks, headerBytes);
    header = parseVlessHeader(buffered, expectedUuidBytes);
    if (header) {
      firstPayload = buffered.slice(header.headerLength);
    } else if (headerBytes > 64 * 1024) {
      // A legitimate header is tiny; refuse to buffer without bound.
      throw new VlessError('VLESS header too large');
    }
  }

  const socket = connect({ hostname: header.hostname, port: header.port });
  try {
    await socket.opened;
  } catch (err) {
    throw new VlessError(
      `TCP connect to ${header.hostname}:${header.port} failed: ${err.message}`,
      1011,
    );
  }

  // VLESS response header: version echoed back, addons length 0.
  webSocket.send(new Uint8Array([header.version, 0]));

  const socketWriter = socket.writable.getWriter();
  remoteReader = socket.readable.getReader();

  const clientToRemote = (async () => {
    try {
      if (firstPayload.length > 0) {
        await socketWriter.write(firstPayload);
      }
      for (;;) {
        const { done, value } = await incomingReader.read();
        if (done) break;
        if (value.length > 0) {
          // Awaiting write() is the backpressure point toward the target.
          await socketWriter.write(value);
        }
      }
    } finally {
      try {
        await socketWriter.close();
      } catch {
        // Target already gone; the other pump reports the real end.
      }
    }
  })();

  const remoteToClient = (async () => {
    try {
      for (;;) {
        const { done, value } = await remoteReader.read();
        if (done) break;
        if (value.length === 0) continue;
        // Respect a backed-up WebSocket if the runtime exposes it.
        while (
          typeof webSocket.bufferedAmount === 'number' &&
          webSocket.bufferedAmount > 1024 * 1024
        ) {
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
        webSocket.send(value);
      }
    } finally {
      try {
        webSocket.close(1000, 'target closed');
      } catch {
        // Already closed.
      }
    }
  })();

  try {
    await Promise.all([clientToRemote, remoteToClient]);
  } finally {
    closeIncoming();
    try {
      await socket.close();
    } catch {
      // Already closed.
    }
    try {
      webSocket.close(1000, 'session ended');
    } catch {
      // Already closed.
    }
  }
}

export default {
  async fetch(request) {
    if (!isValidUuid(UUID)) {
      // Placeholder never replaced, or a malformed UUID was deployed.
      // Fail closed: never run as an unauthenticated proxy.
      return new Response(
        'vpngate-front misconfigured: UUID placeholder was not replaced ' +
          'with a valid UUID at deploy time. Redeploy with deploy_worker.py.\n',
        { status: 500, headers: { 'content-type': 'text/plain; charset=utf-8' } },
      );
    }

    const upgrade = request.headers.get('Upgrade');
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      return new Response('vpngate-front: WebSocket upgrade required.\n', {
        status: 200,
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    }

    let earlyData = null;
    const earlyDataHeader = request.headers.get('sec-websocket-protocol');
    if (earlyDataHeader) {
      try {
        earlyData = base64UrlToBytes(earlyDataHeader.split(',')[0].trim());
      } catch {
        return new Response('invalid early data encoding\n', { status: 400 });
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.binaryType = 'arraybuffer';
    server.accept();

    handleSession(server, earlyData).catch((err) => {
      const code = err instanceof VlessError ? err.closeCode : 1011;
      try {
        server.close(code, String(err.message || err).slice(0, 120));
      } catch {
        // Already closed.
      }
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
