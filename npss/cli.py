import argparse
import asyncio
import json
import sys
from .engine import scan

def main():
    p=argparse.ArgumentParser(prog='npss',description='Authorized Network Port & Service Scanner')
    p.add_argument('-t','--target',required=True)
    p.add_argument('-p','--ports',default='1-1024')
    p.add_argument('--timeout',type=float,default=.8)
    p.add_argument('--concurrency',type=int,default=100)
    p.add_argument('--banner',action='store_true')
    p.add_argument('--yes-authorized',action='store_true')
    a=p.parse_args()
    if not a.yes_authorized: p.error('Authorization required; use --yes-authorized only with permission.')
    try:
        result=asyncio.run(scan(a.target,a.ports,a.timeout,a.concurrency,a.banner))
        print(json.dumps(result,indent=2))
        print('Results were held in process memory; no report file was written.')
    except (ValueError,KeyboardInterrupt) as exc:
        print('NP-SS: '+(str(exc) or 'Scan interrupted.'),file=sys.stderr)
        raise SystemExit(2)
