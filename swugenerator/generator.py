# Copyright (C) 2022 Stefano Babic
#
# SPDX-License-Identifier: GPLv3
import errno
import json
import logging
import os
import re
import shutil
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp

import libconf

from swugenerator.swu_file import SWUFile
from swugenerator.artifact import Artifact


MAX_EXTRA_SIGNATURES = 4
MAX_EXTRA_SIGNATURE_SIZE = 1024 * 1024
SIGNATURE_NAME = "sw-description.sig"


def is_signature_name(name: str) -> bool:
    suffix = name[len(SIGNATURE_NAME):]
    return name.startswith(SIGNATURE_NAME) and (
        not suffix or (suffix.isascii() and suffix.isdigit())
    )


def validate_signature_layout(has_primary: bool, extra_count: int) -> None:
    if extra_count and not has_primary:
        raise ValueError("--sign-extra requires -k/--sign")
    if extra_count > MAX_EXTRA_SIGNATURES:
        raise ValueError(
            f"at most {MAX_EXTRA_SIGNATURES} additional signatures are supported"
        )


class SWUGenerator:
    # functions that can be called from sw-description as $name(parms)
    TEMPLATE_FUNCTIONS = ("swupdate_get_sha256", "swupdate_get_size")

    def __init__(
        self,
        template,
        out,
        confvars,
        dirs,
        crypt,
        aeskey,
        firstiv,
        encrypt_swdesc=False,
        no_compress=False,
        no_encrypt=False,
        no_ivt=False,
        no_hash=False,
        extra_files=None,
        keep_names=False,
        embedded_scripts=None,
        extra_signers=None,
        cms_recipients=None,
    ):
        self.extra_signers = list(extra_signers or [])
        validate_signature_layout(bool(crypt), len(self.extra_signers))
        self.swdescription = template
        # encrypted artifacts keep their name, without .enc
        self.keep_names = keep_names
        self.artifacts = []
        self.out = open(out, "wb")
        self.artifactory = dirs
        self.cpiofile = SWUFile(self.out)
        self.vars = confvars
        self.lines = []
        self.conf = libconf.AttrDict()
        self.filelist = []
        self.temp = TemporaryDirectory()
        self.signtool = crypt
        self.aeskey = aeskey
        self.aesiv = firstiv
        self.encryptswdesc = encrypt_swdesc
        self.nocompress = no_compress
        self.noencrypt = no_encrypt
        self.noivt = no_ivt
        self.nohash = no_hash
        # files packed as they are, even if sw-description does not use them
        self.extra_files = list(extra_files or [])
        # Lua files joined into the embedded-script of sw-description
        self.embedded_scripts = list(embedded_scripts or [])
        # certificates sw-description is encrypted for with CMS
        self.cms_recipients = list(cms_recipients or [])
        self.cms_dir = None
        self.is_json = False

    @staticmethod
    def generate_iv():
        return secrets.token_hex(16)

    @staticmethod
    def generate_key():
        return secrets.token_hex(32)

    def _read_swdesc(self):
        with open(self.swdescription, "r", encoding="utf-8") as f:
            self.lines = f.readlines()
            f.close()

    def close(self):
        self.temp.cleanup()
        self.cpiofile.add_trailer()
        self.out.close()

    def abort(self):
        # do not leave an incomplete SWU behind
        self.temp.cleanup()
        self.out.close()
        if os.path.exists(self.out.name):
            os.remove(self.out.name)

    def process_compressed_entry(self, entry, cmp, new):
        cmds = {
            "xz": ["xz", "-f", "-k", "-c"],
            "zlib": ["gzip", "-f", "-9", "-n", "-c", "--rsyncable"],
            "zstd": ["zstd", "-z", "-k", "-T0", "-f", "-c"],
        }
        cmd = cmds.get(cmp)
        if not cmd:
            logging.critical("Wrong compression algorithm: %s", cmp)
            sys.exit(1)

        new_path = os.path.join(self.temp.name, new.newfilename) + "." + cmp
        new.newfilename = new.newfilename + "." + cmp

        cmd = cmd + [new.fullfilename]

        try:
            with open(new_path, "wb") as compressed:
                subprocess.run(cmd, stdout=compressed, check=True)
        except (subprocess.CalledProcessError, OSError):
            logging.critical(
                "Cannot compress %s with %s", entry["filename"], cmd
            )
            sys.exit(1)

        new.fullfilename = new_path

    def _processing(self, entry):
        """Returns how the artifact of an entry is processed before packing"""
        cmp = None if self.nocompress else entry.get("compressed")
        delta = not cmp and entry.get("type") == "delta"
        encrypt = entry.get("encrypted") is True and not self.noencrypt
        return (cmp, delta, encrypt)

    def process_entry(self, entry):
        if "filename" not in entry:
            return
        if self.extra_signers and is_signature_name(entry["filename"]):
            logging.critical("%s is a reserved signature filename", entry["filename"])
            sys.exit(1)
        # the SWU is flat, a filename cannot have a directory
        if os.path.basename(entry["filename"]) != entry["filename"]:
            logging.critical(
                "Invalid filename %s: no directory is allowed", entry["filename"]
            )
            sys.exit(1)
        processing = self._processing(entry)
        new = None
        for image in self.artifacts:
            # the same file can be reused only if processed in the same way
            if image.filename == entry["filename"] and image.processing == processing:
                new = image
                break
        if not new:
            logging.debug("New artifact %s", entry["filename"])
            new = Artifact(entry["filename"])
            new.processing = processing
            if not new.findfile(self.artifactory):
                logging.critical("Artifact %s not found", entry["filename"])
                sys.exit(22)

            new.newfilename = entry["filename"]

            if not self.nocompress and (cmp := entry.get("compressed")):
                self.process_compressed_entry(entry, cmp, new)
            # compression cannot be used with delta, because it has own compressor
            elif ("type" in entry) and entry["type"] == "delta":
                cmd = [
                    "zck",
                    "-u",
                    "--chunk-hash-type",
                    "sha256",
                    "--output",
                    new.fullfilename + ".zck",
                    new.fullfilename,
                ]
                try:
                    subprocess.run(cmd, check=True)
                except (subprocess.CalledProcessError, OSError):
                    logging.critical(
                        "Cannot create ZCK %s with %s", entry["filename"], cmd
                    )
                    sys.exit(1)

                # Now extract header
                cmd = [
                    "zck_read_header",
                    "-v",
                    new.fullfilename + ".zck",
                ]
                try:
                    result = subprocess.run(cmd,
                                            check=True,
                                            capture_output=True,
                                            text=True)
                except (subprocess.CalledProcessError, OSError):
                    logging.critical(
                        "Cannot extract ZCK Header %s with %s", entry["filename"], cmd
                    )
                    sys.exit(1)

                found_header =  re.search(r"Header size: (\d+)", result.stdout)
                if not found_header:
                    logging.critical(
                        "Cannot find ZCK Header size for %s in %s", entry["filename"], cmd
                    )
                    sys.exit(1)
                header_size = int(found_header.group(1))
                zckheaderfile = os.path.join(self.temp.name, new.newfilename)

                with open(zckheaderfile, "wb") as zck:
                    with open(new.fullfilename + ".zck", "rb") as tmpzck:
                        while header_size:
                            chunk = tmpzck.read(header_size)
                            if not chunk:
                                break
                            zck.write(chunk)
                            header_size -= len(chunk)
                new.fullfilename = zckheaderfile

            # Encrypt if required
            if "encrypted" in entry and entry["encrypted"] is True and not self.noencrypt:
                key = self.aeskey
                # the key is in the encrypted sw-description: without -K,
                # each artifact gets its own one
                if not key and self.cms_recipients:
                    key = self.generate_key()
                if not key:
                    logging.critical(
                        "%s must be encrypted, but no encryption key is given",
                        entry["filename"],
                    )
                    sys.exit(1)
                if self.noivt:
                    if not self.aesiv:
                        logging.critical(
                            "%s must be encrypted, but no initialization vector is given",
                            entry["filename"],
                        )
                        sys.exit(1)
                    iv = self.aesiv
                else:
                    iv = self.generate_iv()

                if not self.keep_names:
                    new.newfilename = new.newfilename + "." + "enc"
                new_path = os.path.join(self.temp.name, new.newfilename)
                new.encrypt(new_path, key, iv)
                new.fullfilename = new_path
                # recompute sha256, now for the encrypted file
                entry["ivt"] = iv
                new.ivt = iv
                new.aeskey = key

            for image in self.artifacts:
                if image.newfilename == new.newfilename:
                    logging.critical(
                        "%s is used with incompatible attributes, it would be stored twice as %s%s",
                        entry["filename"], new.newfilename,
                        " (encrypted and not: do not use --keep-names)" if self.keep_names else "",
                    )
                    sys.exit(1)
            self.artifacts.append(new)
        else:
            logging.debug("Artifact %s already stored", entry["filename"])

        entry["filename"] = new.newfilename
        if not self.nohash:
            entry["sha256"] = new.getsha256()
        # size is checked by SWUpdate against the file in the SWU, after
        # compression and encryption: $swupdate_get_size() returns the
        # size of the original file, set it again like sha256
        if "size" in entry:
            entry["size"] = type(entry["size"])(os.path.getsize(new.fullfilename))
        # with --no-encrypt, keep the ivt set in sw-description, if any
        if processing[2]:
            entry["ivt"] = new.ivt
            # SWUpdate has no AES key of its own with an asymmetrically
            # encrypted sw-description: it reads the key of each artifact
            if self.cms_recipients:
                entry["aes-key"] = new.aeskey
            entry.setdefault("properties", {}) \
                 .update({ "decrypted-size": str(new.getsize()) })
        # no-decompressed-size is for swugenerator only, SWUpdate ignores it
        if entry.get("compressed") and not self.nocompress \
                and entry.get("no-decompressed-size") is not True:
            entry.setdefault("properties", {}) \
                 .update({ "decompressed-size": str(new.getsize()) })

    def find_files_in_swdesc(self, first):
        for n, val in first.items():
            # libconfig groups and JSON objects, libconfig lists and JSON arrays
            if isinstance(val, dict):
                self.find_files_in_swdesc(val)
            elif isinstance(val, (tuple, list)):
                for t in val:
                    if isinstance(t, dict):
                        self.find_files_in_swdesc(t)
            else:
                logging.debug("%s = %s", n, val)
                if n == "filename":
                    self.filelist.append(first)

    def add_extra_files(self):
        """Packs the extra files as they are, after the artifacts"""
        for name in self.extra_files:
            if os.path.basename(name) != name:
                logging.critical(
                    "Invalid extra file %s: no directory is allowed", name
                )
                sys.exit(1)
            if name in ("sw-description", SIGNATURE_NAME) or (
                self.extra_signers and is_signature_name(name)
            ):
                logging.critical("%s cannot be added as extra file", name)
                sys.exit(1)
            # already in the SWU, as an artifact of sw-description
            if any(name in (a.filename, a.newfilename) for a in self.artifacts):
                logging.debug("Extra file %s already in the SWU", name)
                continue
            extra = Artifact(name)
            if not extra.findfile(self.artifactory):
                logging.critical("Extra file %s not found", name)
                sys.exit(22)
            logging.debug("Extra file %s", name)
            self.artifacts.append(extra)

    @staticmethod
    def _has_key(node, key):
        if isinstance(node, dict):
            return key in node or any(
                SWUGenerator._has_key(v, key) for v in node.values()
            )
        if isinstance(node, (tuple, list)):
            return any(SWUGenerator._has_key(v, key) for v in node)
        return False

    def add_embedded_script(self):
        """Joins the Lua files into the embedded-script of sw-description"""
        if not self.embedded_scripts:
            return
        # SWUpdate takes one script only: do not hide one of the template
        if self._has_key(self.conf, "embedded-script"):
            logging.critical(
                "sw-description has already an embedded-script, "
                "it cannot be added from files"
            )
            sys.exit(1)
        script = ""
        for name in self.embedded_scripts:
            try:
                with open(name, "r", encoding="utf-8") as f:
                    code = f.read()
            except (OSError, UnicodeDecodeError) as error:
                logging.critical("Cannot read embedded script %s: %s", name, error)
                sys.exit(1)
            if code and not code.endswith("\n"):
                code += "\n"
            script += code
        # quotes and backslashes are escaped when sw-description is written
        self.conf["software"]["embedded-script"] = script

    def save_swdescription(self, filename, contents):
        with open(filename, "w", encoding="utf-8") as swd:
            swd.write(contents)

    def process(self):
        # fail before any artifact is processed
        recipients = self.collect_cms_recipients()
        self._read_swdesc()
        self._expand_variables()
        self._exec_functions()

        swdesc = ""
        for line in self.lines:
            swdesc = swdesc + line
        # sw-description in JSON starts with an object, libconfig cannot
        self.is_json = swdesc.lstrip().startswith("{")
        if self.is_json:
            try:
                self.conf = json.loads(swdesc)
            except json.JSONDecodeError as error:
                logging.critical("sw-description is not valid JSON: %s", error)
                sys.exit(1)
        else:
            self.conf = libconf.loads(swdesc)
        if "software" not in self.conf:
            logging.critical("sw-description has no software block")
            sys.exit(1)
        self.add_embedded_script()
        self.find_files_in_swdesc(self.conf["software"])

        sw = Artifact("sw-description")
        sw.fullfilename = os.path.join(self.temp.name, sw.filename)
        self.artifacts.append(sw)
        signatures = []
        if self.signtool:
            for index, tool in enumerate([self.signtool, *self.extra_signers]):
                sig = Artifact(f"{SIGNATURE_NAME}{index}" if index else SIGNATURE_NAME)
                sig.fullfilename = os.path.join(self.temp.name, sig.filename)
                self.artifacts.append(sig)
                signatures.append((tool, sig))

        for entry in self.filelist:
            self.process_entry(entry)

        self.add_extra_files()

        if self.is_json:
            swdesc = json.dumps(self.conf, indent=4) + "\n"
        else:
            swdesc = libconf.dumps(self.conf)

            # libconf writes newlines and tabs in a string as \n and \t,
            # and an embedded-script results in a single line. Write them
            # as they are, as libconfig accepts them in a string, but not
            # a "\\n" or "\\t" for an escaped backslash followed by n or t
            swdesc = re.sub(r"(?<!\\)((?:\\\\)*)\\n", "\\1\n", swdesc)
            swdesc = re.sub(r"(?<!\\)((?:\\\\)*)\\t", "\\1\t", swdesc)

        swdesc_filename = os.path.join(self.temp.name, sw.filename)
        self.save_swdescription(swdesc_filename, swdesc)

        for index, (tool, sig) in enumerate(signatures):
            tool.prepare_cmd(swdesc_filename, sig.fullfilename)
            if not index:
                tool.sign()
                continue
            tool.sign(signature_name=sig.filename)
            try:
                size = os.path.getsize(sig.fullfilename)
            except OSError as error:
                logging.critical("Cannot generate %s: %s", sig.filename, error)
                sys.exit(1)
            if not 0 < size < MAX_EXTRA_SIGNATURE_SIZE:
                logging.critical("%s must be nonempty and smaller than 1 MiB", sig.filename)
                sys.exit(1)

        # Encrypt sw-description if required
        if self.encryptswdesc:
            if not self.aeskey:
                logging.critical(
                    "sw-description must be encrypted, but no encryption key is given"
                )
                sys.exit(1)
            if not self.aesiv:
                logging.critical(
                    "sw-description must be encrypted, but no initialization vector is given"
                )
                sys.exit(1)

            iv = self.aesiv
            sw.fullfilename = swdesc_filename
            swdesc_enc = swdesc_filename + ".enc"
            sw.encrypt(swdesc_enc, self.aeskey, iv)
            shutil.copyfile(swdesc_enc, sw.fullfilename)

        if recipients:
            self.encrypt_swdesc_cms(swdesc_filename, recipients)

        for artifact in self.artifacts:
            self.cpiofile.addartifacttoswu(artifact.fullfilename)

    PEM_CERT = re.compile(
        r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
    )

    def collect_cms_recipients(self):
        """Returns the recipient certificates, one PEM certificate each

        A recipient is a file with one or more PEM certificates, or a
        directory with such files. openssl reads only the first certificate
        of a file, so each one is written into its own file. Their names are
        short and relative to the directory, so that the command line of
        openssl stays short also with many devices.
        """
        if not self.cms_recipients:
            return []
        files = []
        for path in self.cms_recipients:
            if os.path.isdir(path):
                names = sorted(os.listdir(path))
                files += [
                    os.path.join(path, n) for n in names
                    if os.path.isfile(os.path.join(path, n))
                ]
            elif os.path.isfile(path):
                files.append(path)
            else:
                logging.critical("Recipient certificate %s not found", path)
                sys.exit(1)
        certs = {}
        for name in files:
            try:
                with open(name, "r", encoding="ascii") as f:
                    found = self.PEM_CERT.findall(f.read())
            except (OSError, UnicodeDecodeError) as error:
                logging.critical("Cannot read recipient certificate %s: %s", name, error)
                sys.exit(1)
            if not found:
                logging.critical("No PEM certificate in %s", name)
                sys.exit(1)
            for cert in found:
                # a device given twice is a recipient once
                certs.setdefault(cert, name)
        # not a name an artifact can get in the same directory
        self.cms_dir = mkdtemp(prefix=".recipients-", dir=self.temp.name)
        recipients = []
        for n, cert in enumerate(certs):
            recipients.append(str(n))
            with open(os.path.join(self.cms_dir, str(n)), "w", encoding="ascii") as f:
                f.write(cert + "\n")
        logging.info("sw-description is encrypted for %d devices", len(recipients))
        return recipients

    def encrypt_swdesc_cms(self, swdesc_filename, recipients):
        """Encrypts sw-description with CMS for the recipient certificates"""
        swdesc_enc = swdesc_filename + ".cms"
        # -binary: sw-description must not be changed to CRLF, or the
        # signature, done on the plain file, does not match anymore
        cmd = [
            "openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc",
            "-in", swdesc_filename, "-out", swdesc_enc, "-outform", "DER",
        ] + recipients
        try:
            subprocess.run(
                cmd, check=True, capture_output=True, text=True, cwd=self.cms_dir
            )
        except subprocess.CalledProcessError as error:
            logging.critical(
                "Cannot encrypt sw-description with CMS: %s", error.stderr.strip()
            )
            sys.exit(1)
        except OSError as error:
            if error.errno == errno.E2BIG:
                logging.critical(
                    "Cannot encrypt sw-description for %d devices at once: "
                    "split them into groups, a SWU for each group",
                    len(recipients),
                )
            else:
                logging.critical("Cannot encrypt sw-description with CMS: %s", error)
            sys.exit(1)
        shutil.copyfile(swdesc_enc, swdesc_filename)

    def _expand_variable(self, m):
        name = m.group("variable_name")
        if name not in self.vars:
            logging.critical("Variable %s in sw-description is not defined", name)
            sys.exit(1)
        return str(self.vars[name])

    def _expand_variables(self):
        variable = re.compile(r"@@(?P<variable_name>\w+)@@")
        write_lines = []
        for line in self.lines:
            # values can contain further variables: without a loop between
            # them, they are all expanded after len(self.vars) passes
            for _ in range(len(self.vars) + 1):
                line, expanded = variable.subn(self._expand_variable, line)
                if not expanded:
                    break
            else:
                logging.critical(
                    "Recursive variable definition in sw-description: %s",
                    line.strip(),
                )
                sys.exit(1)
            write_lines.append(line)
        self.lines = write_lines

    def _call_function(self, m):
        name = m.group("function_name")
        if name not in self.TEMPLATE_FUNCTIONS:
            logging.critical("Unknown function %s in sw-description", name)
            sys.exit(1)
        ret = getattr(self, name)(m.group("parms"))
        if ret is None:
            logging.critical(
                "%s(%s) failed: artifact not found", name, m.group("parms")
            )
            sys.exit(1)
        return ret

    def _exec_functions(self):
        # parameters end at the first ')', so other parentheses
        # on the same line are not taken as part of them
        function = re.compile(r"\$(?P<function_name>\w+)\((?P<parms>[^)]+)\)")
        self.lines = [function.sub(self._call_function, line) for line in self.lines]

    def setenckey(self, k, iv):
        self.aeskey = k
        self.aesiv = iv

    def swupdate_get_sha256(self, filename):
        a = Artifact(filename)
        if a.findfile(self.artifactory):
            return a.getsha256()
        return None

    def swupdate_get_size(self, filename):
        a = Artifact(filename)
        if a.findfile(self.artifactory):
            return str(a.getsize())
        return None
