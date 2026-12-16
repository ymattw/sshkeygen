# sshkeygen

Brute-force searching ECDSA P384 (`ecdsa-sha2-nistp384`) SSH key pairs whose
public key ends with desired suffixes. Useful for creating vanity SSH keys
with a recognizable name or handle embedded in the public key itself.

## Usage

```
% make
% ./sshkeygen [-i] [-n numWorkers] <suffix>...
```

Options:

- `-i`: Ignore case; search all valid case combinations of each suffix (e.g.,
  `-i /matw` is equivalent to `/{m,M}{a,A}{t,T}w`)
- `-n numWorkers`: Number of workers to utilize (default 1)

Note: `ecdsa-sha2-nistp384` public keys always end with `==` padding, and the
last base64 character before `==` is always one of `A`, `Q`, `g`, or `w`.
Do not include trailing `=` in suffixes.

## Example usage

```
# Take multiple suffixes, fully utilize 2 cores, you will see 200% CPU usage
./sshkeygen -n 2 /maw /Maw +maw +Maw

# Fully utilize all cores, search all valid case combinations of each suffix
./sshkeygen -n $(nproc) -i /maw +maw ymattw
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
systemd-run --user --scope -p CPUQuota=50% ./sshkeygen -n 2 /maw
```

On macOS, use `taskpolicy -b` to run in background QoS (scheduled on efficiency
cores on Apple Silicon to reduce system impact and heat):

```
taskpolicy -b ./sshkeygen -n 2 /maw
```

### Performance

On an Apple M1 Pro machine, running with 4 workers can search ~207K key pairs
per second.

On a decent VPS with 4 vCore 8G memory, running with 2 workers can search ~90K
key pairs per second.

So depending on your hardware -

- Searching a 3-letter suffix such as `/me` only takes a few seconds.
- Searching a 4-letter suffix such as `/git` takes a few minutes.
- Longer suffix might take a from a few hours up to a whole night.

As a real example, with 4 workers on Appe M1 Pro, it took me about only 1 hour
to find this cool key pair ([public key](https://github.com/ymattw.keys)).
