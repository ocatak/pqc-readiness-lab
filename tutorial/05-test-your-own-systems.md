# 5. Testing your own systems

The lab's reference cases tell you whether your *tools* are right. This chapter uses the lab to
test *your own* configurations and clients, without scanning anything in production.

## 5.1 Test a server configuration before deploying it

```sh
make test-config CONFIG=/path/to/your/nginx.conf
make test-config CONFIG=/etc/ssh/sshd_config NAME=bastion
make test-config CONFIG=mosquitto.conf TYPE=mosquitto TOOLS=1
```

What happens:

1. `scripts/test_config.py` reads your file and takes **only the settings that decide the
   handshake**: protocol versions, key-exchange groups or algorithms, and ciphers (it prints
   them). Certificates, paths and includes are ignored, and your file is not changed.
2. It starts a temporary lab container with those settings, using the lab's certificate and
   OpenSSL 3.5 / OpenSSH 10.
3. The reference checker reports what the server really does; with `TOOLS=1` every
   third-party tool runs too, and `results/custom-<name>-*.md` shows where they disagree.

If the server does not even start, the script shows the error. That is a finding too: for
example a group name that the new library no longer accepts.

Try the examples in `examples/configs/`:

| File | What you should see |
|---|---|
| `nginx-mozilla-intermediate.conf` | A "hardened" config from a widely copied guide: TLS 1.3, but **no post-quantum** group, because the explicit curve list removes it |
| `nginx-pq-ready.conf` | The same config with `X25519MLKEM768` added in front: hybrid, classical clients still work |
| `nginx-old-kyber-draft.conf` | An early-adopter config: the server **fails to start** on OpenSSL 3.5 because the draft group name is gone |
| `sshd-hardened-2023.conf` | Post-quantum through sntrup761, but no ML-KEM |
| `mosquitto-tls.conf` | Does pinning the TLS version change anything? Run it and see. |

Keep in mind that the result shows what your *settings* do with OpenSSL 3.5. A production server
with an older library may support fewer groups, so also check the library versions there.

## 5.2 Test your clients: who would break under a post-quantum policy?

```sh
make expose                                   # only this computer can connect
make expose EXPOSE_BIND=0.0.0.0               # devices on your network can connect too
make observer-log                             # live view of every connection
```

Then point real clients at the observers:

- **TLS:** `https://<this-computer>:8443/` from browsers, scripts, Java services, monitoring
  agents, IoT devices. The page shows the negotiated group, and `make observer-log` records
  every connection, including the post-quantum groups the client *offered*.
- **SSH:** `ssh -p 2222 anyone@<this-computer>` from automation tools, backup jobs, network
  equipment. Login is impossible by design; the handshake is all that is logged.

```
[PQ  ] TLS 192.168.1.31  X25519MLKEM768   TLSv1.3  offered-PQ=X25519MLKEM768  Mozilla/5.0 ...
[CLAS] TLS 192.168.1.40  X25519           TLSv1.3  offered-PQ=none            Java-http-client/21
[CLAS] SSH 192.168.1.50  curve25519-sha256 SSH-2   offered-PQ=-               SSH-2.0-paramiko_3.4
```

Every `CLAS` line is a client that would be locked out by a hybrid-only server
(`tls-hybrid-only` in the lab) and that does not protect its traffic against
harvest-now-decrypt-later today.

**Certificates.** Clients must trust the lab CA (`ca/out/ca-ecdsa.crt`) or skip verification
for the test. If devices connect by IP address or another host name, add it to the observer's
certificate first:

```sh
make observer-cert SANS="IP:192.168.1.20,DNS:mylaptop.local"
```

**Safety.** Only the two observers are reachable from outside; they echo handshake details and
nothing else. Run `make unexpose` when you are done.

## 5.3 Check a tool before you trust it on production

Before running any scanner against your real services, run `make eval` (chapter 2) and look at
its row in the report. If it misreported the NIST-curve hybrid, pure ML-KEM or ML-DSA cases,
expect the same blind spots on your network.
