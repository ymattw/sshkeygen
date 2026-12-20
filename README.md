# sshkeygen

Brute-force searching SSH key pairs (`ecdsa-sha2-nistp384` or post-quantum
hybrid `ssh-mldsa44-ed25519`) whose public key ends with desired suffixes. Uses
Apple Metal GPU acceleration on macOS and batched CPU workers on other
platforms.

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
- `-n numWorkers`: Number of CPU workers (default: half of available CPU cores;
  ignored on macOS Metal, which submits short ~6 ms GPU batches so desktop
  rendering can preempt smoothly between dispatches)

Note:

- For `p384` (`ecdsa-sha2-nistp384`), each suffix must end with `A`, `Q`, `g`,
  or `w` (case-insensitive with `-i`) and may be up to 62 characters long; the
  trailing `==` padding does not count and should not be included in suffixes.
- For `mldsa44` (`ssh-mldsa44-ed25519`), suffixes have no last-character
  constraint and may be up to 42 characters long.

## Example usage

```
# Take multiple suffixes (uses Metal automatically on macOS)
./sshkeygen /mattw /Mattw +mattw +Mattw

# Search all valid case combinations (use -n to set CPU workers on non-macOS)
./sshkeygen -i /mattw +mattw ymattw

# Search post-quantum hybrid ssh-mldsa44-ed25519 keys (OpenSSH 10.6+)
./sshkeygen -t mldsa44 -i /matt
```

Once a match is found for a suffix (or all valid case combinations of it when
`-i` is used), the program saves the matching key pair in the current directory
as `<timestamp>.key` and `<timestamp>.key.pub`, stops searching for that target,
and exits automatically once all targets have been found. To stop early, press
`Ctrl+C`.

### Limiting CPU usage

On Linux (CPU mode), use `systemd-run` (cgroups v2) to cap CPU usage (e.g.,
`50%` for half a core, `200%` for 2 cores):

```
systemd-run --user --scope -p CPUQuota=50% ./sshkeygen -n 2 /mattw
```

### Performance

| Platform                          | Key type  | Algorithm             | Throughput       |
| :-------------------------------- | :-------- | :-------------------- | :--------------- |
| Apple M4 Mac mini (10-core Metal) | `p384`    | `ecdsa-sha2-nistp384` | ~26.9M pairs/sec |
| Apple M4 Mac mini (10-core Metal) | `mldsa44` | `ssh-mldsa44-ed25519` | ~6.6M pairs/sec  |
| Linux x86_64 (2 vCPU EPYC-Genoa)  | `p384`    | `ecdsa-sha2-nistp384` | ~965K pairs/sec  |
| Linux x86_64 (2 vCPU EPYC-Genoa)  | `mldsa44` | `ssh-mldsa44-ed25519` | ~133K pairs/sec  |

Sample runs on an Apple M4 Mac mini (actual time varies with luck):

- `./sshkeygen -t mldsa44 /git` (4 characters): 1.3s
- `./sshkeygen -t mldsa44 /matt` (5 characters): 2m42s
- `./sshkeygen /mattw` (6 characters, `p384`): 2m8s
- `./sshkeygen -i /ymattw` (7 characters, case-insensitive `p384`): 5m10s to
  find the first one

As another real example on the same Mac mini, finding this case-sensitive
7-character `p384` suffix `/ymattw` took only 26m32s
([public key](https://github.com/ymattw.keys)).
