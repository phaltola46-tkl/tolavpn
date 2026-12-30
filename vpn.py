#!/usr/bin/env python3
"""
SOCKS5 Proxy — ដំណើរការបានភ្លាម
Usage: python3 socks5.py [port]
"""
import asyncio, socket, struct, logging, sys

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
log = logging.getLogger('socks5')

REPLY_OK          = b'\x05\x00\x00\x01' + b'\x00'*6
REPLY_CONN_REFUSE = b'\x05\x05\x00\x01' + b'\x00'*6
REPLY_CMD_ERR     = b'\x05\x07\x00\x01' + b'\x00'*6
REPLY_ADDR_ERR    = b'\x05\x08\x00\x01' + b'\x00'*6


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(reader, writer):
    peer = writer.get_extra_info('peername')
    try:
        # 1) Greeting
        try:
            ver, nmethods = await reader.readexactly(2)
        except asyncio.IncompleteReadError:
            return
        if ver != 5:
            return
        await reader.readexactly(nmethods)

        writer.write(b'\x05\x00')     # no auth
        await writer.drain()

        # 2) Request
        ver, cmd, rsv, atyp = await reader.readexactly(4)
        if cmd != 1:                  # CONNECT only
            writer.write(REPLY_CMD_ERR)
            await writer.drain()
            return

        if atyp == 1:                 # IPv4
            addr = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 3:               # domain
            n = (await reader.readexactly(1))[0]
            addr = (await reader.readexactly(n)).decode()
        elif atyp == 4:               # IPv6
            addr = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            writer.write(REPLY_ADDR_ERR)
            await writer.drain()
            return

        port = struct.unpack('!H', await reader.readexactly(2))[0]

        # 3) Connect target
        try:
            r_reader, r_writer = await asyncio.wait_for(
                asyncio.open_connection(addr, port), timeout=15
            )
        except Exception as e:
            log.warning(f'{peer} -> {addr}:{port} FAILED: {e}')
            writer.write(REPLY_CONN_REFUSE)
            await writer.drain()
            return

        log.info(f'{peer} -> {addr}:{port}')

        # 4) Reply OK + pipe
        writer.write(REPLY_OK)
        await writer.drain()
        await asyncio.gather(
            pipe(reader, r_writer),
            pipe(r_reader, writer),
            return_exceptions=True,
        )
    except Exception as e:
        log.error(f'{peer}: {e}')
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main(port=1080):
    server = await asyncio.start_server(handle, '0.0.0.0', port)
    log.info(f'SOCKS5 proxy on 0.0.0.0:{port}')
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1080
    try:
        asyncio.run(main(port))
    except KeyboardInterrupt:
        log.info('stop')