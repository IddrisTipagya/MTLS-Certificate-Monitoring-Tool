# Sample certificates (FAKE, for demos only)

These are fake, self-signed demo certificates for `*.example.test` names.
They contain no private keys (keys are created in memory and thrown away).

Expiry dates are relative to the day they were generated, so regenerate them
before a demo to get the expected statuses:

    .venv/bin/python scripts/generate_sample_certs.py

| File            | Format       | Expected status                        |
|-----------------|--------------|----------------------------------------|
| healthy.pem     | PEM          | healthy (~365 days)                    |
| warning.crt     | PEM in .crt  | warning (~25 days)                     |
| critical.cer    | DER in .cer  | critical (~7 days)                     |
| expired.der     | DER          | expired (~10 days ago)                 |
| san-multi.pem   | PEM          | healthy (~200 days), 4 SAN names       |
| bundle.pem      | PEM, 2 certs | two results: leaf (~60d) + Demo Root CA |
| not_a_cert.pem  | text         | error (not a certificate)              |
