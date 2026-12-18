# pylint: disable=C0114,C0116,W0621
"""Tests for --cms-recipient: sw-description asymmetrically encrypted with CMS"""
import shutil
import subprocess

import libconf
import pytest

from swugenerator import main
from swugenerator.swu_file import SWUFile

KEY = "aa" * 32
IV = "bb" * 16
DATA_A = b"rootfs\n" * 100
DATA_B = b"kernel\n" * 50

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def device(workdir, name):
    """Creates the key pair of a device, returns (key, certificate)"""
    key = workdir / f"{name}-key.pem"
    cert = workdir / f"{name}-cert.pem"
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key))
    openssl("req", "-new", "-x509", "-key", str(key), "-out", str(cert),
            "-subj", f"/O=SWUpdate/CN={name}", "-days", "1")
    return key, cert


@pytest.fixture()
def workdir(tmp_path):
    (tmp_path / "rootfs.img").write_bytes(DATA_A)
    (tmp_path / "kernel.img").write_bytes(DATA_B)
    (tmp_path / "aes.key").write_text(f"key={KEY}\niv={IV}\n")
    (tmp_path / "sw-description").write_text(
        'software = { version = "1.0"; images: ( '
        '{ filename = "rootfs.img"; device = "/dev/null"; encrypted = true; }, '
        '{ filename = "kernel.img"; device = "/dev/null"; encrypted = true; }, '
        '{ filename = "rootfs.img"; device = "/dev/zero"; encrypted = true; } '
        '); }\n'
    )
    return tmp_path


def create(workdir, *options):
    main.parse_args(
        ["-a", str(workdir), "-s", str(workdir / "sw-description"),
         "-o", str(workdir / "out.swu"), "-n", *options, "create"]
    )
    outdir = workdir / "extracted"
    with open(workdir / "out.swu", "rb") as f:
        names = SWUFile(f).extract(str(outdir))
    return names, outdir


def decrypt_swdesc(outdir, key, cert):
    return openssl("cms", "-decrypt", "-inform", "DER", "-binary",
                   "-in", str(outdir / "sw-description"),
                   "-inkey", str(key), "-recip", str(cert))


def decrypt_artifact(path, image):
    return openssl("enc", "-d", "-aes-256-cbc", "-K", image["aes-key"],
                   "-iv", image["ivt"], "-in", str(path))


def test_each_device_decrypts(workdir):
    devices = [device(workdir, f"dev{i}") for i in range(2)]
    names, outdir = create(
        workdir, *[a for _, cert in devices for a in ("--cms-recipient", str(cert))]
    )
    assert names == ["sw-description", "rootfs.img.enc", "kernel.img.enc"]
    # not readable without a device key
    with pytest.raises(UnicodeDecodeError):
        (outdir / "sw-description").read_bytes().decode("utf-8")

    plain = [decrypt_swdesc(outdir, key, cert) for key, cert in devices]
    assert plain[0] == plain[1]
    images = libconf.loads(plain[0].decode()).software.images
    for image, data in zip(images, [DATA_A, DATA_B, DATA_A]):
        assert decrypt_artifact(outdir / image.filename, image) == data
    # without -K, a random key for each artifact, shared by its entries
    assert images[0]["aes-key"] != images[1]["aes-key"]
    assert images[0]["aes-key"] == images[2]["aes-key"]
    assert len(images[0]["aes-key"]) == 64


def test_other_device_cannot_decrypt(workdir):
    _, cert = device(workdir, "dev0")
    other_key, other_cert = device(workdir, "other")
    _, outdir = create(workdir, "--cms-recipient", str(cert))
    with pytest.raises(subprocess.CalledProcessError):
        decrypt_swdesc(outdir, other_key, other_cert)


def test_key_of_k_option(workdir):
    key, cert = device(workdir, "dev0")
    _, outdir = create(workdir, "-K", str(workdir / "aes.key"), "--cms-recipient", str(cert))
    images = libconf.loads(decrypt_swdesc(outdir, key, cert).decode()).software.images
    assert all(image["aes-key"] == KEY for image in images)
    assert decrypt_artifact(outdir / images[1].filename, images[1]) == DATA_B


def test_signature_on_plain_swdesc(workdir):
    key, cert = device(workdir, "dev0")
    sign_key, sign_cert = device(workdir, "signer")
    names, outdir = create(
        workdir, "-k", f"CMS,{sign_key},{sign_cert}", "--cms-recipient", str(cert)
    )
    assert names[:2] == ["sw-description", "sw-description.sig"]
    plain = workdir / "plain"
    plain.write_bytes(decrypt_swdesc(outdir, key, cert))
    openssl("cms", "-verify", "-inform", "DER", "-binary",
            "-in", str(outdir / "sw-description.sig"), "-content", str(plain),
            "-CAfile", str(sign_cert), "-purpose", "any", "-out", "/dev/null")


def test_without_cms_no_aes_key(workdir):
    _, outdir = create(workdir, "-K", str(workdir / "aes.key"))
    assert "aes-key" not in (outdir / "sw-description").read_text()


def test_missing_certificate(workdir, caplog):
    with pytest.raises(SystemExit):
        create(workdir, "--cms-recipient", str(workdir / "missing.pem"))
    assert "missing.pem not found" in caplog.text
    assert not (workdir / "out.swu").exists()


def test_no_certificate_in_file(workdir, caplog):
    (workdir / "bad.pem").write_text("not a certificate\n")
    with pytest.raises(SystemExit):
        create(workdir, "--cms-recipient", str(workdir / "bad.pem"))
    assert "No PEM certificate in" in caplog.text
    assert not (workdir / "out.swu").exists()


def test_invalid_certificate(workdir, caplog):
    (workdir / "bad.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    )
    with pytest.raises(SystemExit):
        create(workdir, "--cms-recipient", str(workdir / "bad.pem"))
    assert "Cannot encrypt sw-description with CMS" in caplog.text
    assert not (workdir / "out.swu").exists()


def recipients_of(outdir):
    """Number of recipients of the encrypted sw-description"""
    out = openssl("cms", "-cmsout", "-print", "-inform", "DER",
                  "-in", str(outdir / "sw-description")).decode()
    return out.count("d.kari:") + out.count("d.ktri:")


def test_bundle_and_directory(workdir):
    devices = [device(workdir, f"dev{i}") for i in range(5)]
    # a bundle with two devices, a directory with the others, one of them
    # also in the bundle and in a file with text around the certificate
    (workdir / "bundle.pem").write_text(
        "".join(cert.read_text() for _, cert in devices[:2])
    )
    certdir = workdir / "certs"
    certdir.mkdir()
    for i, (_, cert) in enumerate(devices[1:]):
        (certdir / f"c{i}.crt").write_text("subject=...\n" + cert.read_text())
    _, outdir = create(
        workdir, "--cms-recipient", str(workdir / "bundle.pem"),
        "--cms-recipient", str(certdir),
    )
    assert recipients_of(outdir) == 5
    for key, cert in devices:
        assert b"software" in decrypt_swdesc(outdir, key, cert)


def test_not_with_aes_swdesc(workdir):
    _, cert = device(workdir, "dev0")
    with pytest.raises(SystemExit):
        create(workdir, "-K", str(workdir / "aes.key"), "-t", "--cms-recipient", str(cert))
    assert not (workdir / "out.swu").exists()
