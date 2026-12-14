"""Legacy shim so `python setup.py develop` works without the `wheel` package.

Setuptools reads all metadata from pyproject.toml; this file exists only because
an offline editable install (no network, no wheel) needs the legacy develop path.
"""

from setuptools import setup

setup()
