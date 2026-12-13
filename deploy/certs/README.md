# Extra certificate authorities (optional)

Leave this folder empty on a normal network.

Some company networks inspect HTTPS traffic and re-sign it with their own
certificate authority. Building the images then fails with
`CERTIFICATE_VERIFY_FAILED` (pip) or `SELF_SIGNED_CERT_IN_CHAIN` (npm), because
the build containers do not trust that authority.

If that happens, ask your IT team for the inspection CA certificate in PEM
format, save it here with a `.crt` extension (for example `company-ca.crt`) and
run `docker compose up -d --build` again. The build trusts certificates in this
folder only while it downloads packages; they are not added to the running
containers.

`*.crt` and `*.pem` files here are ignored by git, so they are never committed.
