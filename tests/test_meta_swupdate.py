# pylint: disable=C0114,C0116,W0621
"""Tests for several CMS signers, JSON sw-description and extra files"""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from swugenerator import main
from swugenerator.swu_file import SWUFile
from swugenerator.swu_sign import SWUSignCMS, SWUSignRSA

ARTIFACT = b"payload of the artifact\n"


#### command line of openssl cms ####
def test_cms_single_signer_command_is_unchanged():
    sign = SWUSignCMS("key", "cert", "pass", "chain")
    sign.prepare_cmd("in", "out")
    assert sign.signcmd == [
        "openssl", "cms", "-sign", "-in", "in", "-out", "out", "-signer", "cert",
        "-inkey", "key", "-outform", "DER", "-nosmimecap", "-binary",
        "-passin", "file:pass", "-certfile", "chain",
    ]


def test_cms_several_signers_md_and_certfiles():
    sign = SWUSignCMS("k1", "c1", None, "chain1")
    sign.add_signer("k2", "c2", certfile="chain2")
    sign.add_certfile("chain3")
    sign.add_certfile("chain1")  # already there
    sign.set_md("sha512")
    sign.prepare_cmd("in", "out")
    assert sign.signcmd == [
        "openssl", "cms", "-sign", "-in", "in", "-out", "out", "-signer", "c1",
        "-inkey", "k1", "-signer", "c2", "-inkey", "k2", "-md", "sha512",
        "-outform", "DER", "-nosmimecap", "-binary",
        "-certfile", "chain1", "-certfile", "chain2", "-certfile", "chain3",
    ]


def test_cms_signers_share_the_password_file():
    sign = SWUSignCMS("k1", "c1", None, None)
    sign.add_signer("k2", "c2", passin="pass")
    assert sign.passin == "pass"
    sign.add_signer("k3", "c3", passin="pass")
    with pytest.raises(ValueError):
        sign.add_signer("k4", "c4", passin="other")


#### combination of -k options ####
def test_several_cms_options_are_one_signature():
    sign = main.parse_signing_options(
        ["CMS,k1,c1,pass", "CMS,k2,c2,,chain2"], cms_md="sha256", cms_certfiles=["chain3"]
    )
    assert isinstance(sign, SWUSignCMS)
    assert (sign.key, sign.cert) == ("k1", "c1")
    assert sign.signers == [("k2", "c2")]
    assert sign.md == "sha256"
    assert sign.certfiles == ["chain2", "chain3"]


def test_one_option_is_unchanged():
    sign = main.parse_signing_options(["RSA,key"])
    assert isinstance(sign, SWUSignRSA)
    assert sign.key == "key"


@pytest.mark.parametrize(
    "options,kwargs",
    [
        (["CMS,k1,c1", "RSA,key"], {}),
        (["RSA,k1", "RSA,k2"], {}),
        (["CMS,k1,c1,p1", "CMS,k2,c2,p2"], {}),
        (["RSA,key"], {"cms_md": "sha256"}),
        (["RSA,key"], {"cms_certfiles": ["chain"]}),
    ],
)
def test_invalid_combinations(options, kwargs):
    with pytest.raises(main.InvalidSigningOption):
        main.parse_signing_options(options, **kwargs)


def test_cms_options_need_cms(tmp_path):
    for extra in (["--cms-md", "sha256"], ["--cms-certfile", "chain"]):
        with pytest.raises(SystemExit):
            main.parse_args(["-s", "sw-description", "-o", str(tmp_path / "x.swu")]
                            + extra + ["create"])


#### end to end ####
def extract(swu, outdir):
    """Files of a SWU, in their order"""
    with open(swu, "rb") as f:
        SWUFile(f).extract(str(outdir))
    with open(swu, "rb") as f:
        data = f.read()
    names = []
    pos = 0
    while True:
        pos = data.find(b"070702", pos)
        if pos < 0:
            break
        namesize = int(data[pos + 94:pos + 102], 16)
        name = data[pos + 110:pos + 110 + namesize - 1].decode()
        if name == "TRAILER!!!":
            break
        names.append(name)
        filesize = int(data[pos + 54:pos + 62], 16)
        pos += 110 + namesize
        pos += -pos % 4 + filesize
    return names


@pytest.fixture()
def workdir(tmp_path):
    (tmp_path / "rootfs.img").write_bytes(ARTIFACT)
    (tmp_path / "extra.txt").write_bytes(b"not in sw-description\n")
    return tmp_path


LIBCONFIG = """software =
{
    version = "1.0";
    images: ( { filename = "rootfs.img"; device = "/dev/null"; type = "raw"; } );
}
"""

@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
@pytest.mark.parametrize("cms_key", ["ec", "ML-DSA-65"])
def test_mixed_rsa_cms_signatures(workdir, cms_key):
    def openssl(*args):
        return subprocess.run(["openssl", *args], cwd=workdir, check=True,
                              capture_output=True)

    openssl("genpkey", "-algorithm", "RSA", "-out", "rsa.pem")
    openssl("pkey", "-in", "rsa.pem", "-pubout", "-out", "rsa.pub")
    if cms_key == "ec":
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-out", "cms.key")
    else:
        algorithms = openssl("list", "-signature-algorithms").stdout
        if b"ML-DSA-65" not in algorithms:
            pytest.skip("OpenSSL does not support ML-DSA-65")
        openssl("genpkey", "-algorithm", cms_key, "-out", "cms.key")
    openssl("req", "-new", "-x509", "-key", "cms.key", "-out", "cms.pem",
            "-subj", "/CN=CMS signer", "-days", "1")
    desc = workdir / "sw-description"
    desc.write_text(LIBCONFIG)
    swu = workdir / "mixed.swu"
    main.parse_args(["-a", str(workdir), "-s", str(desc), "-o", str(swu),
                     "-k", f"RSA,{workdir / 'rsa.pem'}", "--sign-extra",
                     f"CMS,{workdir / 'cms.key'},{workdir / 'cms.pem'}",
                     "--sign-extra", f"RSA,{workdir / 'rsa.pem'}",
                     "--cms-md", "sha512", "create"])
    out = workdir / "extracted"
    out.mkdir()
    assert extract(swu, out) == [
        "sw-description", "sw-description.sig", "sw-description.sig1",
        "sw-description.sig2", "rootfs.img",
    ]
    for suffix in ("", "2"):
        openssl("dgst", "-sha256", "-verify", "rsa.pub", "-signature",
                f"extracted/sw-description.sig{suffix}", "extracted/sw-description")
    openssl("cms", "-verify", "-binary", "-inform", "DER", "-in",
            "extracted/sw-description.sig1", "-content", "extracted/sw-description",
            "-CAfile", "cms.pem", "-purpose", "any", "-out", "verified")


@pytest.mark.parametrize("size", [None, 0, 1024 * 1024, "fail"])
def test_invalid_additional_signature(workdir, caplog, size):
    desc = workdir / "sw-description"
    desc.write_text(LIBCONFIG)
    swu = workdir / "bad.swu"
    script = workdir / "sign.py"
    script.write_text(
        "import sys\nfrom pathlib import Path\n"
        f"size = {size!r}\n"
        "if size == 'fail':\n    sys.exit(1)\n"
        "if size is not None:\n    Path(sys.argv[2]).write_bytes(bytes(size))\n"
    )
    with pytest.raises(SystemExit):
        main.parse_args(["-a", str(workdir), "-s", str(desc), "-o", str(swu),
                         "-k", "CUSTOM,cp", "--sign-extra", f"CUSTOM,{sys.executable},{script}",
                         "create"])
    assert sum("sw-description.sig1" in record.message for record in caplog.records) == 1
    assert not swu.exists()


def cms_test_certs(workdir, count):
    certs = []
    for n in range(1, count + 1):
        key, cert = workdir / f"key{n}.pem", workdir / f"cert{n}.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(key),
                        "-out", str(cert), "-subj", f"/CN=signer{n}", "-days", "1"],
                       check=True, capture_output=True)
        certs.append((key, cert))
    return certs


def verify_cms_signature(signature: Path, manifest: Path) -> str:
    subprocess.run(
        ["openssl", "cms", "-verify", "-inform", "DER", "-binary", "-noverify",
         "-in", str(signature), "-content", str(manifest), "-out", "/dev/null"],
        check=True, capture_output=True,
    )
    return subprocess.run(
        ["openssl", "cms", "-cmsout", "-print", "-inform", "DER",
         "-in", str(signature)],
        check=True, capture_output=True, text=True,
    ).stdout


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_cms_with_two_signers(workdir):
    certs = cms_test_certs(workdir, 2)
    (workdir / "sw-description").write_text(LIBCONFIG)
    swu = workdir / "out.swu"
    main.parse_args(["-a", str(workdir), "-s", str(workdir / "sw-description"),
                     "-o", str(swu),
                     "-k", f"CMS,{certs[0][0]},{certs[0][1]}",
                     "-k", f"CMS,{certs[1][0]},{certs[1][1]}",
                     "--cms-md", "sha512", "create"])
    out = workdir / "extracted"
    out.mkdir()
    assert extract(swu, out) == ["sw-description", "sw-description.sig", "rootfs.img"]

    printed = verify_cms_signature(out / "sw-description.sig", out / "sw-description")
    # one SignerInfo for each signer, both with the digest given
    signer_infos = printed[printed.index("signerInfos:"):]
    assert signer_infos.count("d.issuerAndSerialNumber") == 2
    assert signer_infos.count("algorithm: sha512") == 2


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_numbered_cms_uses_shared_options(workdir):
    certs = cms_test_certs(workdir, 4)
    desc = workdir / "sw-description"
    desc.write_text(LIBCONFIG)
    swu = workdir / "numbered.swu"
    main.parse_args(
        ["-a", str(workdir), "-s", str(desc), "-o", str(swu),
         "-k", f"CMS,{certs[0][0]},{certs[0][1]}",
         "-k", f"CMS,{certs[1][0]},{certs[1][1]}",
         "--sign-extra", f"CMS,{certs[2][0]},{certs[2][1]}",
         "--cms-md", "sha512", "--cms-certfile", str(certs[3][1]), "create"]
    )
    out = workdir / "extracted"
    out.mkdir()
    assert extract(swu, out) == ["sw-description", "sw-description.sig",
                                 "sw-description.sig1", "rootfs.img"]
    for name, count in [("sw-description.sig", 2), ("sw-description.sig1", 1)]:
        printed = verify_cms_signature(out / name, out / "sw-description")
        assert "CN=signer4" in printed
        signers = printed[printed.index("signerInfos:"):]
        assert signers.count("d.issuerAndSerialNumber") == count
        assert signers.count("algorithm: sha512") == count


def test_json_sw_description(workdir):
    template = {
        "software": {
            "version": "@@VERSION@@",
            "images": [{"filename": "rootfs.img", "device": "/dev/null", "type": "raw",
                        "size": "$swupdate_get_size(rootfs.img)"}],
        }
    }
    (workdir / "sw-description").write_text(json.dumps(template, indent=2))
    (workdir / "config").write_text('variables: { VERSION = "2.3"; };\n')
    swu = workdir / "out.swu"
    main.parse_args(["-a", str(workdir), "-s", str(workdir / "sw-description"),
                     "-c", str(workdir / "config"), "-o", str(swu), "create"])
    out = workdir / "extracted"
    out.mkdir()
    assert extract(swu, out) == ["sw-description", "rootfs.img"]
    swdesc = json.loads((out / "sw-description").read_text())
    image = swdesc["software"]["images"][0]
    assert swdesc["software"]["version"] == "2.3"
    assert image["sha256"] == hashlib.sha256(ARTIFACT).hexdigest()
    assert image["size"] == str(len(ARTIFACT))


def test_invalid_json_sw_description(workdir):
    (workdir / "sw-description").write_text('{ "software": { "version": "1.0", }')
    with pytest.raises(SystemExit):
        main.parse_args(["-a", str(workdir), "-s", str(workdir / "sw-description"),
                         "-o", str(workdir / "out.swu"), "create"])
    assert not (workdir / "out.swu").exists()


def test_extra_files(workdir):
    (workdir / "sw-description").write_text(LIBCONFIG)
    swu = workdir / "out.swu"
    main.parse_args(["-a", str(workdir), "-s", str(workdir / "sw-description"),
                     "-o", str(swu), "--add-file", "extra.txt",
                     "--add-file", "rootfs.img", "create"])
    out = workdir / "extracted"
    out.mkdir()
    # rootfs.img is not added twice, the extra file is packed as it is
    assert extract(swu, out) == ["sw-description", "rootfs.img", "extra.txt"]
    assert (out / "extra.txt").read_bytes() == b"not in sw-description\n"
    assert "extra.txt" not in (out / "sw-description").read_text()


@pytest.mark.parametrize("name", ["missing.txt", "sub/extra.txt", "sw-description"])
def test_invalid_extra_files(workdir, name):
    (workdir / "sw-description").write_text(LIBCONFIG)
    with pytest.raises(SystemExit):
        main.parse_args(["-a", str(workdir), "-s", str(workdir / "sw-description"),
                         "-o", str(workdir / "out.swu"), "--add-file", name, "create"])
    assert not (workdir / "out.swu").exists()
