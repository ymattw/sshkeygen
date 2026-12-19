# sshkeygen

Brute-force searching SSH key pairs (`ecdsa-sha2-nistp384` or post-quantum
hybrid `ssh-mldsa44-ed25519`) whose public key ends with desired suffixes.
Useful for creating vanity SSH keys with a recognizable name or handle embedded
in the public key itself.

## Usage

```
% make
% ./sshkeygen [-t keyType] [-i] [-n numWorkers] <suffix>...
```

Options:

- `-t keyType`: Key type (default `p384`):
  - `p384`: `ecdsa-sha2-nistp384` (aliases: `nistp384`, `ecdsa-p384`,
    `ecdsa-sha2-nistp384`)
  - `mldsa44`: `ssh-mldsa44-ed25519` (aliases: `ml-dsa-44`, `mldsa44-ed25519`,
    `ssh-mldsa44-ed25519`)
- `-i`: Ignore case; search all valid case combinations of each suffix (e.g.,
  `-i /mattw` is equivalent to `/{m,M}{a,A}{t,T}{t,T}w` for `p384`)
- `-n numWorkers`: Number of workers to utilize (default 1)

Note:

- For `p384` (`ecdsa-sha2-nistp384`), each suffix must end with `A`, `Q`, `g`,
  or `w` (case-insensitive with `-i`); the trailing `==` padding does not count
  and should not be included in suffixes.
- For `mldsa44` (`ssh-mldsa44-ed25519`), suffixes have no last-character
  constraint and may be up to 42 characters long.

## Example usage

```
# Take multiple suffixes, fully utilize 2 cores, you will see 200% CPU usage
./sshkeygen -n 2 /matt /Matt +matt +Matt

# Fully utilize all cores, search all valid case combinations of each suffix
./sshkeygen -n $(nproc) -i /matt +matt ymattw

# Search post-quantum hybrid ssh-mldsa44-ed25519 keys (OpenSSH 10.6+)
./sshkeygen -t mldsa44 -n 2 -i /matt
```

Once a match is found for a suffix (or all valid case combinations of it when
`-i` is used), the program saves the matching key pair in the current directory
as `<timestamp>.key` and `<timestamp>.key.pub`, stops searching for that target,
and exits automatically once all targets have been found. To stop early, press
`Ctrl+C`.

### Limiting CPU usage

On Linux, use `systemd-run` (cgroups v2) to cap CPU usage (e.g., `50%` for half
a core, `200%` for 2 cores):

```
systemd-run --user --scope -p CPUQuota=50% ./sshkeygen -n 2 /matt
```

On macOS, use `taskpolicy -b` to run in background QoS (scheduled on efficiency
cores on Apple Silicon to reduce system impact and heat):

```
taskpolicy -b ./sshkeygen -n 2 /matt
```

### Performance

On an Apple M4 Mac mini with 8 workers (`-n 8`, 2-minute sustained run each):

| Key type  | Algorithm             | 2-min total | Throughput      |
| :-------- | :-------------------- | :---------- | :-------------- |
| `p384`    | `ecdsa-sha2-nistp384` | 8.6M pairs  | ~71K pairs/sec  |
| `mldsa44` | `ssh-mldsa44-ed25519` | 58.6M pairs | ~488K pairs/sec |

`mldsa44` is roughly 7x faster because the 32-byte Ed25519 public key sits at
the end of the composite key blob, so each worker only iterates the Ed25519
component and encodes the trailing bytes until a match is found (then rotates
the ML-DSA-44 seed).

So depending on your hardware -

- Searching a 3-letter suffix such as `/me` only takes a few seconds.
- Searching a 4-letter suffix such as `/git` takes a few minutes.
- Longer suffix might take a from a few hours up to a whole night.

As a real example, with 8 workers on Apple Mac Mini 4, it took a night to find
this cool key pair ([public key](https://github.com/ymattw.keys)).
