"""Offline, password-encrypted transfer of a downloaded SQLite backup and .env.

No server endpoint exports .env. The password is read from a terminal, not argv.
The fixed-format envelope authenticates its header and both file contents.
"""
import argparse
import getpass
import os
import shutil
import struct
import sys
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

MAGIC=b'MMIG100\x00'
HEADER=struct.Struct('>8s16s12sQQ')
TAG=16
CHUNK=1024*1024
MAX_ENV=1024*1024
MAX_DB=16384*CHUNK
SQLITE=b'SQLite format 3\x00'

def key(password,salt):
    return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(password.encode('utf-8'))

def private_open(path):
    return os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb')

def validate_sizes(env_size,db_size):
    if not 0<env_size<=MAX_ENV or not 16<=db_size<=MAX_DB:
        raise ValueError('Invalid .env or database size')

def copy_exact(src,dst,count,transform):
    while count:
        chunk=src.read(min(count,CHUNK))
        if not chunk: raise ValueError('Unexpected end of file')
        dst.write(transform(chunk)); count-=len(chunk)

def export_bundle(database,env_file,output,password):
    database,env_file,output=map(Path,(database,env_file,output))
    if len(password)<12: raise ValueError('Use a migration password of at least 12 characters')
    if Path(str(database)+'-wal').exists(): raise ValueError('Use a downloaded standalone backup, not a live SQLite database')
    with database.open('rb') as db, env_file.open('rb') as env:
        es,ds=os.fstat(env.fileno()).st_size,os.fstat(db.fileno()).st_size
        validate_sizes(es,ds)
        if db.read(16)!=SQLITE: raise ValueError('Expected an uncompressed SQLite backup (.db)')
        db.seek(0)
        salt,nonce=os.urandom(16),os.urandom(12)
        header=HEADER.pack(MAGIC,salt,nonce,es,ds)
        cipher=Cipher(algorithms.AES(key(password,salt)),modes.GCM(nonce)).encryptor()
        cipher.authenticate_additional_data(header)
        # Exclusive destination: never overwrite an existing backup.
        out=private_open(output)
        try:
            with out:
                out.write(header)
                copy_exact(env,out,es,cipher.update); copy_exact(db,out,ds,cipher.update)
                if env.read(1) or db.read(1): raise ValueError('Input changed while exporting')
                out.write(cipher.finalize()); out.write(cipher.tag)
                out.flush(); os.fsync(out.fileno())
        except BaseException:
            output.unlink(missing_ok=True); raise

def import_bundle(archive,destination,password):
    archive,destination=Path(archive),Path(destination)
    with archive.open('rb') as src:
        header=src.read(HEADER.size)
        if len(header)!=HEADER.size: raise ValueError('Invalid migration archive')
        magic,salt,nonce,es,ds=HEADER.unpack(header)
        if magic!=MAGIC: raise ValueError('Unsupported migration archive format')
        validate_sizes(es,ds)
        if os.fstat(src.fileno()).st_size!=HEADER.size+es+ds+TAG: raise ValueError('Invalid archive length')
        src.seek(-TAG,os.SEEK_END); tag=src.read(TAG); src.seek(HEADER.size)
        cipher=Cipher(algorithms.AES(key(password,salt)),modes.GCM(nonce,tag)).decryptor()
        cipher.authenticate_additional_data(header)
        # Plaintext is staged in a private directory. No final filenames until authentication succeeds.
        destination.mkdir(mode=0o700,parents=False,exist_ok=False)
        try:
            with tempfile.TemporaryDirectory(prefix='.verify-',dir=destination) as tmp:
                tmp=Path(tmp)
                with private_open(tmp/'.env') as env, private_open(tmp/'backup.db') as db:
                    copy_exact(src,env,es,cipher.update); copy_exact(src,db,ds,cipher.update)
                    cipher.finalize()
                with (tmp/'backup.db').open('rb') as db:
                    if db.read(16)!=SQLITE: raise ValueError('Invalid SQLite backup')
                (tmp/'.env').replace(destination/'.env'); (tmp/'backup.db').replace(destination/'backup.db')
        except BaseException:
            shutil.rmtree(destination); raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest='command',required=True)
    p=commands.add_parser('export'); p.add_argument('--database',required=True); p.add_argument('--env-file',required=True); p.add_argument('--output',required=True)
    p=commands.add_parser('import'); p.add_argument('--archive',required=True); p.add_argument('--destination',required=True)
    a=parser.parse_args()
    try:
        password=getpass.getpass('Migration password: ')
        if a.command=='export':
            if password!=getpass.getpass('Repeat password: '): raise ValueError('Passwords do not match')
            export_bundle(a.database,a.env_file,a.output,password)
        else: import_bundle(a.archive,a.destination,password)
        print('Completed. Keep backup and password safe.')
    except InvalidTag:
        print('Authentication failed: wrong password or damaged archive',file=sys.stderr); return 1
    except (ValueError,OSError) as exc:
        print(str(exc),file=sys.stderr); return 1
    return 0

if __name__=='__main__': raise SystemExit(main())
