import ipaddress
import re
import socket


def parse_ports(value: str) -> list[int]:
    if not value or not value.strip():
        raise ValueError('Enter at least one port or range.')
    ports = set()
    for item in value.split(','):
        item = item.strip()
        if not item:
            raise ValueError('Empty item in port list.')
        if '-' in item:
            parts = item.split('-')
            if len(parts) != 2 or not all(p.strip().isdigit() for p in parts):
                raise ValueError(f'Invalid port range: {item}')
            start, end = map(int, parts)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f'Invalid port range: {item}')
            if end - start > 4095:
                raise ValueError('A range may contain at most 4096 ports.')
            ports.update(range(start, end + 1))
        else:
            if not item.isdigit():
                raise ValueError(f'Invalid port: {item}')
            port = int(item)
            if not 1 <= port <= 65535:
                raise ValueError(f'Port out of range: {port}')
            ports.add(port)
        if len(ports) > 4096:
            raise ValueError('A scan is limited to 4096 unique ports.')
    return sorted(ports)


def validate_target(target: str) -> str:
    target = target.strip()
    if not target or len(target) > 253 or any(c.isspace() for c in target):
        raise ValueError('Enter a valid IP address or hostname.')
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    hostname = target[:-1] if target.endswith('.') else target
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', hostname):
        raise ValueError('Hostname contains invalid characters.')
    if '..' in hostname or any(len(label) > 63 or not label for label in hostname.split('.')):
        raise ValueError('Hostname is malformed.')
    try:
        addresses = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f'Could not resolve hostname: {hostname}') from exc
    if not addresses:
        raise ValueError('Hostname did not resolve to an address.')
    return addresses[0][4][0]
