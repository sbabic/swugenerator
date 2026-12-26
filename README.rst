============
swugenerator
============

A host tool to generate SWU update package for SWUpdate.


SYNOPSIS
========

usage: SWUGenerator [-h] [-K ENCRYPTION_KEY_FILE] [-k SIGN] [-s SW_DESCRIPTION]
                    [-a ARTIFACTORY] [-o SWU_FILE] [-c CONFIG]
                    command

Generator SWU Packages for SWUpdate

positional arguments:
  command:
    {create,sign,extract,mender}  command to be executed
      create              creates a SWU file
      sign                signs an existing SWU file provided by -i
      extract             extracts the files of an existing SWU file provided by -i
      mender              wraps an existing SWU file provided by -i into a Mender Artifact

optional arguments:
  -h, --help            show this help message and exit
  -K ENCRYPTION_KEY_FILE, --encryption-key-file ENCRYPTION_KEY_FILE
                        AES Key to encrypt artifacts
  -n, --no-compress     Do not compress files
  -e, --no-encrypt      Do not encrypt files, for artifacts that are already encrypted.
                        encrypted and ivt are kept as set in sw-description
  -x, --no-ivt          Do not generate IV when encrypting
  --keep-names          Store encrypted artifacts under their name, without
                        the suffix .enc in the SWU and in sw-description
  -y, --no-hash         Do not store sha256 hash in sw-description
  --embedded-script EMBEDDED_SCRIPT
                        Lua file put into sw-description as embedded-script,
                        can be repeated: the files are joined in the given order
  -k SIGN, --sign SIGN  RSA key or certificate to sign the SWU
  -s SW_DESCRIPTION, --sw-description SW_DESCRIPTION
                        sw-description template for the create command
  -t, --encrypt-swdesc  Encrypt sw-description
  --cms-recipient CMS_RECIPIENT
                        device certificates: sw-description is encrypted
                        asymmetrically with CMS for all of them. A file with
                        one or more PEM certificates, or a directory with such
                        files, can be repeated
  -a ARTIFACTORY, --artifactory ARTIFACTORY
                        list of directories where artifacts are searched
  -o SWU_FILE, --swu-file SWU_FILE
                        SWU output file, required for create, sign and mender
  -c CONFIG, --config CONFIG
                        configuration file

The sign, extract and mender commands read an existing SWU, given with
-i/--swu-in-file after the command.


Description
===========

``swugenerator`` is a tool running on host to create and modify SWUpdate's Update
files (SWU). SWU file contains a meta description of the release (``sw-description``),
and swugenerator adds components to a template passed from command line.
This tool requires *openssl* to run and to sign the SWU. It is goal of the tool to fill
the gap with Yocto/OE, where SWU generation is done by classes in the meta-swupdate layer,
but other buildsystems like Debian or Buildroot have no tools to create a SWU.

The tool signs the SWU and can encrypt the artifacts. The tool parses the sw-description,
in libconfig or in JSON (a sw-description starting with ``{``), and provides the following features:

        - replace occurrencies of variables found in the CONFIG file
        - add sha256 to each artifact
        - check if an artifact should be encrypted and encrypts it
        - sign sw-description with one of the methods accepted by SWUpdate
        - pack all artifacts into a SWU file

It maybe run in two steps to create an unsigned swu file and then sign it later in a second call::

    swugenerator -o output.swu -a . -s sw-description.in create
    swugenerator -o signed_output.swu -k CMS,key.pem,ca.crt sign -i output.swu

Names of encrypted artifacts
----------------------------

An encrypted artifact is stored with the suffix ``.enc``, and its ``filename`` in
sw-description is changed accordingly, so that the same file can be packed both
encrypted and not. ``--keep-names`` keeps the original name, as scripts in
sw-description may expect; a file used both encrypted and not is then refused.

Sizes of compressed and encrypted artifacts
-------------------------------------------

For a compressed artifact, the property ``decompressed-size`` is set to the size
of the original file, and for an encrypted one ``decrypted-size``. SWUpdate uses
them to check that the output has enough free space.

``size``, if an entry has it (for example ``size = $swupdate_get_size(file);``),
is instead set to the size of the file as it is stored in the SWU, after
compression and encryption: SWUpdate refuses the SWU if it does not match.

SWUpdate up to 2026.05.2 also uses ``decompressed-size``, when not
``installed-directly``, to check the free space before an artifact is copied to
TMPDIR, although the file is stored there as it is in the SWU, still compressed.
If TMPDIR is small, for example a tmpfs, such an update can fail with "Not
enough free space to extract" although the file fits. ``decrypted-size`` does
not cause this: SWUpdate reads it only for an artifact that is encrypted and not
compressed, and then it is below the size of the encrypted file.

With these SWUpdate versions, use ``installed-directly`` for such artifacts,
make TMPDIR large enough for their original size, or set
``no-decompressed-size`` in the entry. With a tmpfs, an ``embedded-script`` can
raise its limit before any artifact is copied, for example
``os.execute('mount -o remount,size=96M /tmp')``.

``no-decompressed-size = true;`` in an entry of sw-description tells
swugenerator not to add ``decompressed-size`` to it::

    images: ( {
        filename = "rootfs.ext4";
        compressed = "zstd";
        no-decompressed-size = true;
        ...
    } );

It is for swugenerator only: it is kept in the generated sw-description, and
SWUpdate ignores it. A ``decompressed-size`` set in the template is kept as it
is: handlers that need it to install a compressed artifact, such as ``ubivol``,
``flash`` and ``docker_imageload``, fail without it.

CMS signing with several signers
--------------------------------

``-k CMS,...`` can be given more than once: the signature has then a signer for each,
for example a classic and a post-quantum key. SWUpdate verifies all of them, so every
certificate must be in its trust store. The signers must use the same password file::

    swugenerator -o output.swu -a . -s sw-description.in \
        -k CMS,rsa.key,rsa.crt -k CMS,mldsa.key,mldsa.crt --cms-md sha512 create

``--cms-md`` sets the message digest of ``openssl cms`` (needed for keys without a
default digest, such as ML-DSA; one digest is used for all signers), and
``--cms-certfile`` adds a file with intermediate certificates (can be repeated).

Additional signature files
--------------------------

Use ``--sign-extra`` with ``create`` to write a separate signature over
the same manifest. The ``-k`` signature is written to ``sw-description.sig``.
Each ``--sign-extra`` uses the same argument syntax as ``-k`` and writes
one numbered signature immediately after it, in order. Up to four
additional signatures are supported, each nonempty and smaller than 1 MiB::

    swugenerator -o output.swu -a . -s sw-description.in \
        -k RSA,rsa.key --sign-extra CMS,mldsa.key,mldsa.crt --cms-md sha512 create

Verifying a numbered slot requires SWUpdate with ``signature-index`` support.
Repeating ``-k CMS,...`` still adds signers to a single signature.
Each CMS signer argument can include its own certificate chain file.
The CLI options ``--cms-md``, ``--cms-certfile``, ``--engine``, ``--keyform``,
``--provider`` and ``--provider-path`` are shared by all CMS slots; they
do not configure raw RSA or custom signers.

The ``sign`` command only replaces ``sw-description.sig``.
Use ``create`` to generate or refresh numbered slots.

Asymmetrically encrypted sw-description
---------------------------------------

``--cms-recipient`` encrypts sw-description with CMS for a list of device
certificates, as described in "Asymmetrically Encrypted Update Images" of the
SWUpdate documentation: each device decrypts it with its own private key.
SWUpdate must be built with ``CONFIG_ASYM_ENCRYPTED_SW_DESCRIPTION``, and gets
the key pair of the device with ``-K``.

``--cms-recipient`` takes a file with one or more PEM certificates, or a
directory: all its files are read, and each must contain at least one PEM
certificate. It can be repeated, and a certificate found twice is used once.
So a group of devices is given with its directory, without a long command line::

    swugenerator -o output.swu -a . -s sw-description.in \
        -k CMS,key.pem,ca.crt --cms-recipient certs/group-01 create

sw-description grows with the number of devices, about 280 bytes for each
device with secp521r1 keys, and each device downloads all of it: split many
devices into groups, a SWU for each group.

The artifacts are still encrypted with AES. As SWUpdate has no AES key of its own
in this mode, the key of each encrypted artifact is stored as ``aes-key`` in
sw-description, next to its ``ivt``. Without ``-K``, each artifact gets a new
random key, so the keys change with every SWU; with ``-K``, its key is used for all
artifacts. sw-description is signed before it is encrypted, as SWUpdate verifies
the decrypted file. ``--cms-recipient`` cannot be used together with ``-t``.

Extra files
-----------

Only the files that sw-description uses are packed. ``--add-file <name>`` (can be
repeated) adds a file found in the artifactory as it is, even if sw-description does
not use it; a file already in the SWU is not added twice.

Embedded script
---------------

``--embedded-script <file.lua>`` (can be repeated) puts Lua code into sw-description
as ``embedded-script``, so it is written as a normal Lua file and not escaped by
hand. The files are joined in the given order into one script, double quotes and
backslashes are escaped as libconfig and JSON require. The script is set in the
``software`` block; a template that has already an ``embedded-script`` is refused::

    swugenerator -o output.swu -a . -s sw-description.in \
        --embedded-script common.lua --embedded-script board.lua create

Variables of the configuration file are not replaced in the Lua files.

Headers of the files
--------------------

The headers of the files in the SWU do not depend on the build host; every file
has mode 0644, owner and group 0, link count 1, time 0, and device 0, and the
inodes are numbered in order.

Files of 4 GiB and more
-----------------------

The cpio formats of SWUpdate limit a file to 4 GiB - 1 byte. swugenerator
packs bigger files with an extension of the New CRC format (magic 070704),
where the upper 32 bits of the size are in the field rdevmajor. The other
files keep the New CRC format. The SWU can be installed only with a SWUpdate
version that supports the extension: older versions stop the update when they
reach the file.

``cpio -i`` cannot extract such files. The extract command extracts all files of
a SWU as they are stored, encrypted or compressed artifacts are not decoded::

    swugenerator extract -i output.swu -d outdir

Without ``-d``, the files are extracted into the current directory. The
checksums of the files are verified, and files that would be written outside the
directory are refused.

Mender Artifact
---------------

A Mender Server delivers updates only as Mender Artifacts. The ``mender`` command puts
an existing SWU, unchanged and with its signature, into a Mender Artifact (format
version 3) as the payload of type ``swu``, as
``mender-artifact write module-image -T swu`` does. SWUpdate's Mender Suricatta module
takes the SWU out of the artifact while it is downloaded::

    swugenerator -o update.mender mender -i signed_output.swu -D board-a -D board-b -N release-2

Options of the ``mender`` command::

  -i, --swu-in-file SWU_IN_FILE
                        SWU to wrap
  -D, --device-type DEVICE_TYPE
                        compatible device type, can be repeated
  -N, --artifact-name ARTIFACT_NAME
                        artifact name, default: version in sw-description
  -T, --payload-type PAYLOAD_TYPE
                        payload type, default: swu
  -C, --compression {gzip,xz,none}
                        compression of header and payload, default: gzip

The artifact is reproducible with ``SOURCE_DATE_EPOCH``.


Installation
============

To install ``swugenerator`` clone the repository, and from the main project folder run pip (pip3 required):
For new Linux distributions, replace it with `pipx`.

::

    pip install .

To uninstall: ::

    pip uninstall swugenerator
