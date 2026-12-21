# pylint: disable=C0114,C0116,W0621
"""Tests for the size attribute: it is the size of the file in the SWU"""
import shutil

import libconf
import pytest

from swugenerator import main
from swugenerator.swu_file import SWUFile

KEY = "aa" * 32
IV = "bb" * 16

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


@pytest.fixture()
def workdir(tmp_path):
    for name in ("enc.bin", "cmp.bin", "plain.bin", "nosize.bin"):
        (tmp_path / name).write_bytes(b"\0" * 1000)
    (tmp_path / "aes.key").write_text(f"key={KEY}\niv={IV}\n")
    return tmp_path


def create(workdir, images, *options):
    (workdir / "sw-description").write_text(
        'software = { version = "1.0"; images: ( ' + ", ".join(images) + " ); }\n"
    )
    main.parse_args(
        ["-a", str(workdir), "-s", str(workdir / "sw-description"),
         "-o", str(workdir / "out.swu"), "-K", str(workdir / "aes.key"), *options,
         "create"]
    )
    outdir = workdir / "extracted"
    with open(workdir / "out.swu", "rb") as f:
        SWUFile(f).extract(str(outdir))
    swdesc = libconf.loads((outdir / "sw-description").read_text())
    return swdesc.software.images, outdir


IMAGES = [
    '{ filename = "enc.bin"; encrypted = true; size = $swupdate_get_size(enc.bin); }',
    '{ filename = "cmp.bin"; compressed = "zlib"; size = $swupdate_get_size(cmp.bin); }',
    '{ filename = "plain.bin"; size = $swupdate_get_size(plain.bin); }',
    '{ filename = "nosize.bin"; compressed = "zlib"; }',
]


def test_size_of_packed_file(workdir):
    images, outdir = create(workdir, IMAGES)
    for image in images[:3]:
        assert image.size == (outdir / image.filename).stat().st_size
    assert images[0].size == 1008  # AES padding
    assert images[1].size < 1000   # compressed
    assert images[2].size == 1000
    assert "size" not in images[3]


def test_size_as_string_stays_string(workdir):
    images, outdir = create(
        workdir, ['{ filename = "enc.bin"; encrypted = true; size = "1"; }']
    )
    assert images[0].size == str((outdir / "enc.bin.enc").stat().st_size)


def test_size_without_encryption_and_compression(workdir):
    images, outdir = create(workdir, IMAGES[:2], "-e", "-n")
    assert [image.filename for image in images] == ["enc.bin", "cmp.bin"]
    assert all(image.size == 1000 for image in images)
