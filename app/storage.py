"""SQLite storage policy and Linux mount diagnostics."""
import logging, os, re
from pathlib import Path

log = logging.getLogger(__name__)

def filesystem(path, mountinfo=None):
    """Return the filesystem of the deepest matching mount, if known."""
    try:
        path = str(Path(path).resolve())
        if mountinfo is None:
            mountinfo = Path('/proc/self/mountinfo').read_text()
        found = ('', 'unknown')
        for line in mountinfo.splitlines():
            left, right = line.split(' - ', 1)
            mount = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), left.split()[4])
            if (path == mount or path.startswith(mount.rstrip('/') + '/')) and len(mount) >= len(found[0]):
                found = (mount, right.split()[0])
        return found[1]
    except (OSError, ValueError, IndexError):
        return 'unknown'

def journal_mode(path):
    requested = os.getenv('SQLITE_JOURNAL_MODE', 'AUTO').strip().upper()
    if requested not in ('AUTO', 'WAL', 'DELETE'):
        raise RuntimeError('SQLITE_JOURNAL_MODE must be AUTO, WAL or DELETE')
    fs = filesystem(path)
    remote = fs in ('nfs', 'nfs4', 'cifs', 'smb3', 'ceph', 'fuse.ceph', 'fuse.glusterfs', 'glusterfs')
    mode = ('DELETE' if remote else 'WAL') if requested == 'AUTO' else requested
    if remote:
        log.warning('SQLite storage filesystem=%s, journal=%s. Network filesystems are not recommended for a live SQLite database; DELETE is only a single-instance workaround.', fs, mode)
    else:
        log.info('SQLite storage filesystem=%s, journal=%s', fs, mode)
    return mode

def backup_dir(data):
    value = os.getenv('BACKUP_DIR', '').strip()
    return Path(value) if value else data / 'backups'
