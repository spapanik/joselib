# joselib: A JOSE implementation in python

[![build][build_badge]][build_url]
[![lint][lint_badge]][lint_url]
[![tests][tests_badge]][tests_url]
[![license][licence_badge]][licence_url]
[![codecov][codecov_badge]][codecov_url]
[![readthedocs][readthedocs_badge]][readthedocs_url]
[![pypi][pypi_badge]][pypi_url]
[![downloads][pepy_badge]][pepy_url]
[![build automation: yam][yam_badge]][yam_url]
[![Lint: ruff][ruff_badge]][ruff_url]

The JavaScript Object Signing and Encryption (JOSE) technologies - JSON
Web Signature (JWS), JSON Web Encryption (JWE), JSON Web Key (JWK), and
JSON Web Algorithms (JWA) - collectively can be used to encrypt and/or
sign content using a variety of algorithms. While the full set of
permutations is extremely large, and might be daunting to some, it is
expected that most applications will only use a small set of algorithms
to meet their needs.

joselib is class based, does no cryptography of its own — every
primitive comes from [pyca/cryptography] — and is strict by default:
explicit algorithm allowlists, no `none` algorithm, no `RSA1_5`, no
compressed JWE, and canonical, duplicate-free token parsing.

## Usage

```python
import time

from joselib import JWT, OctKey

key = OctKey.generate(32)
jwt = JWT(key, "HS256", audience="my-api")

token = jwt.encode({"sub": "user-42", "aud": "my-api", "exp": int(time.time()) + 300})
claims = jwt.decode(token)
```

Signing (`JWS`), encryption (`JWE`), and key handling (`OctKey`,
`RSAKey`, `ECKey`, `OKPKey`) are documented in the [Documentation].

## Links

- [Documentation]
- [Changelog]

[build_badge]: https://github.com/spapanik/joselib/actions/workflows/build.yml/badge.svg
[build_url]: https://github.com/spapanik/joselib/actions/workflows/build.yml
[lint_badge]: https://github.com/spapanik/joselib/actions/workflows/lint.yml/badge.svg
[lint_url]: https://github.com/spapanik/joselib/actions/workflows/lint.yml
[tests_badge]: https://github.com/spapanik/joselib/actions/workflows/tests.yml/badge.svg
[tests_url]: https://github.com/spapanik/joselib/actions/workflows/tests.yml
[licence_badge]: https://img.shields.io/pypi/l/joselib
[licence_url]: https://joselib.readthedocs.io/en/stable/LICENSE/
[codecov_badge]: https://codecov.io/github/spapanik/joselib/graph/badge.svg?token=Q20F84BW72
[codecov_url]: https://codecov.io/github/spapanik/joselib
[readthedocs_badge]: https://app.readthedocs.org/projects/joselib/badge/?version=latest
[readthedocs_url]: https://joselib.readthedocs.io/en/latest/
[pypi_badge]: https://img.shields.io/pypi/v/joselib
[pypi_url]: https://pypi.org/project/joselib
[pepy_badge]: https://pepy.tech/badge/joselib
[pepy_url]: https://pepy.tech/project/joselib
[yam_badge]: https://img.shields.io/badge/build%20automation-yamk-success
[yam_url]: https://github.com/spapanik/yamk
[ruff_badge]: https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/charliermarsh/ruff/main/assets/badge/v1.json
[ruff_url]: https://github.com/charliermarsh/ruff
[Documentation]: https://joselib.readthedocs.io/en/stable/
[Changelog]: https://joselib.readthedocs.io/en/stable/CHANGELOG/
[pyca/cryptography]: https://cryptography.io/
