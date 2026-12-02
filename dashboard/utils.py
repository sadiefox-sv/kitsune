"""
Small, generic helpers with no business logic of their own --
used by more than one other module, so they live here instead of being
duplicated or creating an import cycle.
"""
import os

def tail_lines(path, n=200, max_bytes=524288):
    """
    Returns up to the last `n` lines of a file, reading at most the
    last `max_bytes` off disk -- never the whole file. 512KB is far
    more than 200 lines need even with long escape-coded lines, and
    keeping it bounded is the whole point: a log that's grown huge
    must not be able to balloon this process's memory just to show
    its tail.
    """
    file_size = os.path.getsize(path)
    read_size = min(file_size, max_bytes)
    with open(path, "rb") as f:
        f.seek(file_size - read_size)
        chunk = f.read(read_size)
    lines = chunk.decode(errors="replace").splitlines(keepends=True)
    if read_size < file_size and lines:
        # We seeked into the middle of the file, so the first line in
        # our chunk is probably a partial line -- drop it.
        lines = lines[1:]
    return lines[-n:]
