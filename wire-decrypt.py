import pathlib
import sys
import os
import json
import subprocess
import io
from pathlib import Path
from ccl_chromium_reader.tools_and_utilities import dump_indexeddb_details
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# File magic headers
FILE_SIGNATURES = {
    b'\x89PNG\r\n\x1a\n': 'png',
    b'\xff\xd8\xff': 'jpg',
    b'GIF87a': 'gif',
    b'GIF89a': 'gif',
    b'\x47\x49\x46\x38': 'gif',
    b'%PDF': 'pdf',
    b'\x50\x4b\x03\x04': 'zip',
    b'\x1f\x8b\x08': 'gz',
    b'BM': 'bmp',
    b'\x00\x00\x01\x00': 'ico',
    b'RIFF': 'wav',
    b'ID3': 'mp3',
    b'\xff\xfb': 'mp3',
    b'ftyp': 'mp4',
    b'\x00\x00\x00\x18ftypmp42': 'mp4',
    b'webp': 'webp',
    b'\x00\x00\x00\x20ftypisom': 'mp4',
}

def detect_file_extension(data):
    """Detect file type from magic header and return extension"""
    if not data:
        return 'bin'
    
    # Check file signatures
    for signature, ext in FILE_SIGNATURES.items():
        if data.startswith(signature):
            return ext
    
    # Default to binary
    return 'bin'

def find_wire_indexeddb(wire_folder):
    """Find the Wire IndexedDB leveldb folder"""
    wire_path = Path(wire_folder)
    
    # Look for the IndexedDB folder
    indexeddb_path = wire_path / "IndexedDB"
    if not indexeddb_path.exists():
        print(f"ERROR: IndexedDB folder not found in {wire_folder}")
        return None
    
    # Find the https_app.wire.com_0.indexeddb.leveldb folder
    target_db_name = "https_app.wire.com_0.indexeddb.leveldb"
    for item in indexeddb_path.iterdir():
        if item.is_dir() and item.name == target_db_name:
            print(f"Found IndexedDB: {item}")
            return str(item)
    
    print(f"ERROR: Could not find {target_db_name} in {indexeddb_path}")
    return None

def find_cache_storage_files(wire_folder):
    """Find potential attachment files in Service Worker CacheStorage"""
    cache_storage_path = Path(wire_folder) / "Service Worker" / "CacheStorage"
    attachments = []
    
    if not cache_storage_path.exists():
        print(f"WARNING: CacheStorage path not found: {cache_storage_path}")
        return attachments
    
    print(f"\nSearching for attachment files in CacheStorage...")
    
    # Recursively search for files that look like attachment files
    # Pattern: 37e27b30c6fbe4303741abc848ca135e61a105f0\b0f6d92f-979f-457f-a738-62b237182439\192ca258d07a0cfe_0
    for root, dirs, files in os.walk(cache_storage_path):
        for file in files:
            file_path = Path(root) / file
            # Files without extensions are more likely to be attachment data
            if '.' not in file or file.startswith('.'):
                relative_path = file_path.relative_to(wire_folder)
                attachments.append({
                    'relative_path': str(relative_path),
                    'full_path': str(file_path),
                    'filename': file
                })
    
    return attachments

def read_file_hex(file_path):
    """Read a file and return hex representation"""
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
        return data
    except Exception as e:
        print(f"ERROR reading {file_path}: {e}")
        return None

def display_hex_dump(data, filename, max_lines=50):
    """Display data in hex dump format"""
    if not data:
        return ""
    
    output = f"\n{'='*80}\nFile: {filename}\nSize: {len(data)} bytes\n{'='*80}\n"
    
    for i in range(0, min(len(data), max_lines * 16), 16):
        hex_part = ' '.join(f'{b:02x}' for b in data[i:i+16])
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        output += f"{i:08x}  {hex_part:<48}  {ascii_part}\n"
    
    if len(data) > max_lines * 16:
        output += f"\n... ({len(data) - max_lines * 16} more bytes) ...\n"
    
    return output

def process_attachment_data(data):
    """
    Process attachment data:
    1. Read bytes 0x0C to 0x0F as length (little-endian)
    2. Drop first 0x18 bytes
    3. Drop next 'length' bytes
    4. Find EOF signature (D8 41 0D 97) and drop everything from that point
    Return processed data
    """
    if len(data) < 0x10:
        print(f"  Data too short ({len(data)} bytes), skipping processing")
        return None
    
    # Read length from bytes 0x0C to 0x0F (4 bytes, little-endian)
    length = int.from_bytes(data[0x0C:0x10], byteorder='little')
    print(f"  Original size: {len(data)} bytes, Length field: 0x{length:08x} ({length})")
    
    # Drop first 0x18 bytes
    data = data[0x18:]
    print(f"  After dropping first 0x18 bytes: {len(data)} bytes")
    
    # Drop next 'length' bytes
    if len(data) < length:
        print(f"  Not enough data to drop {length} bytes (only {len(data)} available)")
        return None
    
    data = data[length:]
    print(f"  After dropping {length} bytes: {len(data)} bytes")
    
    # Find EOF signature (D8 41 0D 97)
    eof_signature = bytes([0xD8, 0x41, 0x0D, 0x97])
    eof_index = data.find(eof_signature)
    
    if eof_index != -1:
        print(f"  Found EOF signature at offset 0x{eof_index:x}")
        data = data[:eof_index]
        print(f"  After dropping EOF and everything after: {len(data)} bytes")
    else:
        print(f"  No EOF signature found")
    
    return data

def decrypt_attachment_with_otr_keys(processed_data, otr_keys, attachment_path):
    """
    Decrypt attachment data using OTR keys:
    1. Extract first 16 bytes as IV
    2. Remove IV from data
    3. Try each OTR key for AES-CBC decryption
    Returns decrypted data and which key worked, or None
    """
    if len(processed_data) < 16:
        print(f"    Data too short for IV extraction ({len(processed_data)} bytes)")
        return None, None
    
    # Extract IV (first 16 bytes)
    iv = processed_data[:16]
    encrypted_data = processed_data[16:]
    
    print(f"    IV: {iv.hex()}")
    print(f"    Encrypted data size: {len(encrypted_data)} bytes")
    print(f"    Trying {len(otr_keys)} OTR keys for decryption...")
    
    # Try each OTR key
    for i, key_data in enumerate(otr_keys):
        try:
            key_bytes = bytes(key_data['bytes'])
            
            # Try AES-256-CBC decryption
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
            decrypted = cipher.decrypt(encrypted_data)
            
            # Try to unpad (PKCS7)
            try:
                unpadded = unpad(decrypted, AES.block_size)
                print(f"    ✓ SUCCESS with OTR key #{i+1}")
                print(f"      Decrypted size: {len(unpadded)} bytes")
                return unpadded, i+1
            except ValueError:
                # Not properly padded, but still might be valid
                print(f"    ? Partial success with OTR key #{i+1} (unpadding failed, using raw decryption)")
                print(f"      Decrypted size: {len(decrypted)} bytes")
                return decrypted, i+1
        
        except Exception as e:
            # Try next key
            continue
    
    print(f"    ✗ Failed to decrypt with any OTR key")
    return None, None

def open_attachments_hex(wire_folder, attachments_list, otr_keys):
    """Open and display attachment files in hex format"""
    if not attachments_list:
        print("No attachments to open")
        return
    
    # Files to skip
    skip_files = {'index', 'the-real-index'}
    
    # Create results folder
    results_folder = Path("results")
    results_folder.mkdir(exist_ok=True)
    
    decrypted_attachments = []
    processed_count = 0
    
    print(f"\nOpening attachment files in hex mode (skipping index files)...")
    
    for att in attachments_list:
        filename = att['filename']
        full_path = att['full_path']
        
        # Skip index files
        if filename in skip_files:
            print(f"  Skipping: {att['relative_path']}")
            continue
        
        print(f"\n  Reading: {att['relative_path']}")
        data = read_file_hex(full_path)
        
        if data:
            # Process the attachment data
            processed_data = process_attachment_data(data)
            
            if processed_data and len(processed_data) > 0:
                print(f"  Attempting decryption...")
                decrypted_data, key_index = decrypt_attachment_with_otr_keys(processed_data, otr_keys, att['relative_path'])
                
                if decrypted_data:
                    # Detect file type from magic header
                    extension = detect_file_extension(decrypted_data)
                    output_filename = f"decrypted_{processed_count}.{extension}"
                    output_path = results_folder / output_filename
                    
                    with open(output_path, 'wb') as f:
                        f.write(decrypted_data)
                    print(f"  Saved decrypted file: {output_path}")
                    
                    decrypted_attachments.append({
                        'path': att['relative_path'],
                        'original_size': len(data),
                        'processed_size': len(processed_data),
                        'decrypted_size': len(decrypted_data),
                        'key_index': key_index,
                        'extension': extension,
                        'output_file': output_filename,
                        'data': decrypted_data
                    })
                
                processed_count += 1
            
            if processed_count >= 10:  # Limit to first 10 files for now
                print(f"\n... (processing first 10 attachment files, {len(attachments_list) - 10} more available) ...\n")
                break
    
    # Save summary to file
    if decrypted_attachments:
        summary_path = results_folder / "decrypted_attachments_summary.txt"
        with open(summary_path, 'w') as f:
            f.write(f"Decrypted Attachments Summary\n")
            f.write(f"Total attachments: {len(attachments_list)}\n")
            f.write(f"Successfully decrypted: {len(decrypted_attachments)}\n\n")
            for att in decrypted_attachments:
                f.write(f"File: {att['path']}\n")
                f.write(f"  Output: {att['output_file']}\n")
                f.write(f"  Original size: {att['original_size']} bytes\n")
                f.write(f"  Processed size: {att['processed_size']} bytes\n")
                f.write(f"  Decrypted size: {att['decrypted_size']} bytes\n")
                f.write(f"  Decrypted with OTR key: #{att['key_index']}\n")
                f.write(f"  Detected extension: .{att['extension']}\n\n")
        
        print(f"\nDecrypted attachments summary saved to {summary_path}")

def extract_otr_keys(results_file):
    """Extract OTR keys from the dumped results"""
    otr_keys_list = []
    
    try:
        with open(results_file, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()
        
        # Search for 'otr_key' entries in the content
        import re
        
        # Find all occurrences of 'otr_key': (tuple of bytes)
        pattern = r"'otr_key':\s*\(([^)]+)\)"
        matches = re.findall(pattern, content)
        
        if matches:
            print(f"\nFound {len(matches)} otr_key entries in results")
            for i, match in enumerate(matches):
                # Convert the tuple string to a list of integers
                try:
                    bytes_list = [int(x.strip()) for x in match.split(',')]
                    otr_keys_list.append({
                        'index': i + 1,
                        'bytes': bytes_list,
                        'hex': ''.join(f'{b:02x}' for b in bytes_list)
                    })
                    print(f"  {i+1}. {bytes(bytes_list).hex()}")
                except Exception as e:
                    print(f"  Error parsing otr_key at index {i}: {e}")
        else:
            print("\nNo otr_key entries found in results")
        
        # Save otr_keys to file
        if otr_keys_list:
            with open("otr_keys.txt", 'w') as f:
                f.write(f"Found {len(otr_keys_list)} OTR Keys\n\n")
                for key_data in otr_keys_list:
                    f.write(f"Key #{key_data['index']}:\n")
                    f.write(f"  Hex: {key_data['hex']}\n")
                    f.write(f"  Bytes: {key_data['bytes']}\n\n")
            print(f"\nOTR keys saved to otr_keys.txt")
        
        return otr_keys_list
    except Exception as e:
        print(f"ERROR reading results file: {e}")
        return otr_keys_list

def main(args):
    if len(args) < 1:
        print(f"USAGE: {pathlib.Path(sys.argv[0]).name} <wire folder path>")
        exit(1)
    
    wire_folder = args[0]
    
    # Verify Wire folder exists
    if not Path(wire_folder).exists():
        print(f"ERROR: Wire folder not found: {wire_folder}")
        exit(1)
    
    # Create results folder
    results_folder = Path("results")
    results_folder.mkdir(exist_ok=True)
    
    print(f"Processing Wire folder: {wire_folder}")
    
    # Find the IndexedDB folder
    ldb_path = find_wire_indexeddb(wire_folder)
    if not ldb_path:
        exit(1)
    
    # Dump IndexedDB data
    print(f"\nDumping IndexedDB data...")
    
    # Capture output in a subprocess
    output_buffer = io.StringIO()
    old_stdout = sys.stdout
    sys.stdout = output_buffer
    
    try:
        dump_indexeddb_details.main([ldb_path])
    finally:
        sys.stdout = old_stdout
    
    # Get the captured output
    captured_output = output_buffer.getvalue()
    
    # Save to results/results.txt
    results_txt_path = results_folder / "results.txt"
    with open(results_txt_path, 'w') as f:
        f.write(captured_output)
    
    print(f"IndexedDB data saved to {results_txt_path}")
    
    # Extract OTR keys from results
    otr_keys = []
    if Path(results_txt_path).exists():
        print(f"\nAnalyzing {results_txt_path} for OTR keys...")
        otr_keys = extract_otr_keys(str(results_txt_path))
        print(f"OTR Keys extraction complete: {len(otr_keys)} keys found")
        
        # Save OTR keys to file
        if otr_keys:
            otr_keys_path = results_folder / "otr_keys.txt"
            with open(otr_keys_path, 'w') as f:
                f.write(f"Found {len(otr_keys)} OTR Keys\n\n")
                for key_data in otr_keys:
                    f.write(f"Key #{key_data['index']}:\n")
                    f.write(f"  Hex: {key_data['hex']}\n")
                    f.write(f"  Bytes: {key_data['bytes']}\n\n")
            print(f"OTR keys saved to {otr_keys_path}")
    
    # Find attachment files in CacheStorage
    attachments = find_cache_storage_files(wire_folder)
    if attachments:
        print(f"\nFound {len(attachments)} potential attachment files")
        
        # Save attachment list to file
        attachments_txt_path = results_folder / "attachments.txt"
        with open(attachments_txt_path, 'w') as f:
            f.write(f"Found {len(attachments)} attachment files\n\n")
            for att in attachments:
                f.write(f"{att['relative_path']}\n")
        print(f"Attachment list saved to {attachments_txt_path}")
        
        # Open and display attachments in hex format
        open_attachments_hex(wire_folder, attachments, otr_keys)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"USAGE: {pathlib.Path(sys.argv[0]).name} <wire folder path>")
        exit(1)
    main(sys.argv[1:])