import runpy
import sys


sys.path.append("/sdk/vendor")
runpy.run_path("/sdk/payload/entry.py", run_name="__main__")
