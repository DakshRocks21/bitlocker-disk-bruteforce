"""
Get the fvek keys
$ vol -f memdump.dump -vvv windows.bitlocker.BitlockerFVEKScan   --tags FVEc Cngb None --dislocker
$ mv *.fvek keys/
"""

import subprocess, os
import sys


def main(disk: str, keys_dir: str):
    result = subprocess.run(
        ["parted", disk, "unit", "b", "print"],
        capture_output=True,
        text=True
    )

    partition = None
    start = None
    end = None
    size = None

    for line in result.stdout.splitlines():
        if "msftdata" not in line:
            continue

        parts = line.split()

        partition = parts[0]
        start = parts[1].rstrip("b")
        end = parts[2].rstrip("b")
        size = parts[3].rstrip("b")
        break

    if partition is None:
        print("No msftdata partition found")
    else:
        print("Choosing Partition:", partition)
        print("Start (bytes):", start)
        print("End (bytes):", end)
        print("Size (bytes):", size)
        

    subprocess.run(["mkdir", "-p", "/mnt/dislocker", "/mnt/decrypted"])

    for key in os.walk(keys_dir):
        for fvek in key[2]:
            if not fvek.endswith(".fvek"):
                continue
            
            fvek_path = os.path.join(keys_dir, fvek)
            print("Trying FVEK:", fvek_path)

            result = subprocess.run(
                [
                    "dislocker",
                    "-V", disk,
                    "-k" + fvek_path,
                    "-O" + start,
                    "/mnt/dislocker"
                ],
                capture_output=True,
                text=True
            )

            if result.returncode != 0:
                print("Dislocker failed:", result.stderr)
                continue

            result = subprocess.run(
                [
                    "mount",
                    "-o", "loop",
                    "/mnt/dislocker/dislocker-file",
                    "/mnt/decrypted"
                ],
                capture_output=True,
                text=True
            )

            if result.returncode == 0:
                print("Successfully mounted with FVEK:", fvek_path)
                exit(0)
            else:
                print("Mount failed:", result.stderr)


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("This script must be run as root.")
        exit(1)
        
    if os.name != "posix":
        print("This script only works on Linux.")
        exit(1)
        
    if len(sys.argv) != 3:
        print("Usage: python brute-decrypt.py <disk> <keys_dir>")
        exit(1)

    disk = sys.argv[1]
    keys_dir = sys.argv[2]
    
    main(disk, keys_dir)
