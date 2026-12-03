# 3. The client side: who actually offers post-quantum key exchange?

A server can only use hybrid ML-KEM if the client offers it. Migration therefore has a client
half: browsers, scripts, services calling other services, monitoring agents.

```sh
make clients   # -> results/clients-<time>.md
```

Each client connects **with its default settings** to `client-observer`, an nginx server that
accepts every common hybrid and classical group without forcing one, and returns the group it
negotiated:

```
group=0x11ec protocol=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384
```

nginx prints post-quantum groups as codepoints: `0x11ec` = X25519MLKEM768, `0x11eb` =
SecP256r1MLKEM768, `0x11ed` = SecP384r1MLKEM1024. You will see the same in real server logs.

| Client | Stack |
|---|---|
| openssl s_client, curl | system OpenSSL |
| wget | GnuTLS or OpenSSL, as packaged |
| python3 urllib, node https | the OpenSSL they are linked against |
| go net/http | Go crypto/tls |
| java HttpClient | JDK JSSE |
| OpenSSH client | against `ssh-default` |

## Questions for discussion

1. Which clients became post-quantum through an OS or runtime upgrade alone?
2. Which client would block a migration if your server went hybrid-only (`tls-hybrid-only`)?
3. The server `tls-default` has no PQ configuration at all. Why is it post-quantum anyway, and
   is that a good thing for an audit trail?

Try it by hand:

```sh
make tools-shell
curl -s --cacert ca/out/ca-bundle.crt https://client-observer/
java /opt/clients/java/PqClient.java https://client-observer/
```
