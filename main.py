import argparse
import uvicorn
from npss.cli import main as cli_main

def launch_gui(): uvicorn.run('npss.api:app',host='127.0.0.1',port=8765,log_level='warning',access_log=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description='NP-SS launcher')
    p.add_argument('mode',choices=['gui','cli'],nargs='?',default='gui')
    args,remaining=p.parse_known_args()
    if args.mode=='gui': launch_gui()
    else:
        import sys
        sys.argv=['npss',*remaining]
        cli_main()
