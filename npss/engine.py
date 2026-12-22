import asyncio
from datetime import datetime, timezone
from .validation import parse_ports, validate_target

SERVICE_NAMES = {21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',110:'POP3',111:'RPCBind',135:'MSRPC',139:'NetBIOS',143:'IMAP',389:'LDAP',443:'HTTPS',445:'SMB',465:'SMTPS',587:'SMTP Submission',636:'LDAPS',993:'IMAPS',995:'POP3S',1433:'MS SQL',1521:'Oracle',2049:'NFS',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',5900:'VNC',5985:'WinRM-HTTP',5986:'WinRM-HTTPS',6379:'Redis',8080:'HTTP-Alt',8443:'HTTPS-Alt',9200:'Elasticsearch',3268:'AD Global Catalog',27017:'MongoDB'}
HTTP_PORTS = {80,8000,8008,8080,8888}
AD_PORTS = {53,88,135,389,445,464,636,3268,3269,9389}

async def _probe(host, port, timeout, sem, grab_banner):
    async with sem:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            banner = None
            if grab_banner:
                try:
                    if port in HTTP_PORTS:
                        writer.write(b'HEAD / HTTP/1.0\\r\\nHost: scanner.local\\r\\nConnection: close\\r\\n\\r\\n')
                        await writer.drain()
                    data = await asyncio.wait_for(reader.read(512), min(timeout, 1.5))
                    banner = data.decode('utf-8', errors='replace').strip()[:180] or None
                except (asyncio.TimeoutError, OSError):
                    banner = None
            return {'port':port,'state':'open','service':SERVICE_NAMES.get(port,'unknown'),'banner':banner}
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return {'port':port,'state':'not-open','service':SERVICE_NAMES.get(port,'unknown'),'banner':None}
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

async def scan(target, port_spec='1-1024', timeout=0.8, concurrency=100, grab_banner=False):
    if not 0.2 <= timeout <= 5:
        raise ValueError('Timeout must be between 0.2 and 5 seconds.')
    if not 1 <= concurrency <= 250:
        raise ValueError('Concurrency must be between 1 and 250.')
    ip = validate_target(target)
    ports = parse_ports(port_spec)
    sem = asyncio.Semaphore(concurrency)
    probes = await asyncio.gather(*[_probe(ip,p,timeout,sem,grab_banner) for p in ports])
    opened = [p for p in probes if p['state'] == 'open']
    return {'target':target,'resolved_ip':ip,'started_at':datetime.now(timezone.utc).isoformat(),'ports_checked':len(ports),'open_count':len(opened),'open_ports':sorted(opened,key=lambda x:x['port']),'ad_related_ports':sorted({p['port'] for p in opened if p['port'] in AD_PORTS}),'notes':['An open port is an observation, not proof of a vulnerability.','AD-related ports are indicators only; validate host role independently.']}
