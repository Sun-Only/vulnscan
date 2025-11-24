import asyncio
from urllib.parse import urlparse

common_ports = [21, 22, 80, 443, 3306, 6379]

async def check_port(host, port, timeout=1.0):
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        if hasattr(writer, 'wait_closed'):
            await writer.wait_closed()
        return True
    except Exception:
        return False

async def plugin(session, target):  # session 未使用，保留签名
    parsed = urlparse(target)
    host = parsed.hostname or target
    findings = []
    for p in common_ports:
        if await check_port(host, p):
            findings.append({
                'plugin': 'portscan',
                'type': 'Open Port',
                'detail': f'主机 {host} 端口 {p} 开放',
                'risk': 'Info',
            })
    return findings
