import asyncio
from npss.engine import scan


def test_scan_finds_local_tcp_listener():
    async def scenario():
        async def handler(reader, writer):
            writer.write(b'NPSS-TEST')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        server=await asyncio.start_server(handler,'127.0.0.1',0)
        port=server.sockets[0].getsockname()[1]
        try:
            result=await scan('127.0.0.1',str(port),timeout=1,concurrency=2,grab_banner=True)
            assert result['open_count']==1
            assert result['open_ports'][0]['port']==port
            assert result['open_ports'][0]['state']=='open'
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())


def test_scan_rejects_unsafe_limits():
    async def scenario():
        try:
            await scan('127.0.0.1','80',timeout=10)
        except ValueError as exc:
            assert 'Timeout' in str(exc)
        else:
            raise AssertionError('Expected timeout validation failure')
    asyncio.run(scenario())
