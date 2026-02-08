import pathlib
import sys
from ccl_chromium_reader.tools_and_utilities import dump_indexeddb_details

def main(args):
    dump_indexeddb_details.main(args)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"USAGE: {pathlib.Path(sys.argv[0]).name} <ldb dir path>")
        exit(1)
    main(sys.argv[1:])