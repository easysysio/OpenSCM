# Downloads

Choose your platform to download OpenSCM. Version **1.1.6** is the current stable release.

!!! tip "Most people do not need this page"
    On Linux, macOS and FreeBSD, one command installs the agent, picks the
    right architecture and configures it:

    ```bash
    curl -fsSL https://repo.openscm.io/install.sh | sh -s -- \
        --server https://your-openscm-server
    ```

    The tables below are for choosing a specific file — air-gapped installs,
    your own automation, or building a golden image. See the
    [Installation Guide](installation.md) for both routes.

---

## Server (`scmserver`)

The central server manages agents, policies, and compliance reports.

=== "Debian / Ubuntu"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 (amd64) | [:material-download: scmserver_1.1.6-1_amd64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmserver/scmserver_1.1.6-1_amd64.deb) |
    | ARM64 (aarch64) | [:material-download: scmserver_1.1.6-1_arm64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmserver/scmserver_1.1.6-1_arm64.deb) |

    ```bash
    sudo dpkg -i scmserver_1.1.6-1_amd64.deb
    ```

=== "RedHat / Fedora / openSUSE"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmserver-1.1.6-1.x86_64.rpm](https://repo.openscm.io/stable/redhat/scmserver-1.1.6-1.x86_64.rpm) |
    | ARM64 (aarch64) | [:material-download: scmserver-1.1.6-1.aarch64.rpm](https://repo.openscm.io/stable/redhat/scmserver-1.1.6-1.aarch64.rpm) |

    ```bash
    sudo rpm -i scmserver-1.1.6-1.x86_64.rpm
    ```

=== "Windows"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmserver-1.1.6-1-x86_64.exe](https://repo.openscm.io/stable/windows/scmserver-1.1.6-1-x86_64.exe) |
    | ARM64 | [:material-download: scmserver-1.1.6-1-aarch64.exe](https://repo.openscm.io/stable/windows/scmserver-1.1.6-1-aarch64.exe) |

    Run the installer and follow the setup wizard. The server will be registered
    as a Windows Service automatically.

---

## Agent (`scmclient`)

The agent is installed on every system you want to monitor. Unless you need a
particular file, use the one-line installer above — it selects the correct
package for the machine it runs on.

=== "Debian / Ubuntu"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 (amd64) | [:material-download: scmclient_1.1.6-1_amd64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_amd64.deb) |
    | ARM64 (aarch64) | [:material-download: scmclient_1.1.6-1_arm64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_arm64.deb) |
    | ARMv6+ (armhf; Raspberry Pi Zero and up) | [:material-download: scmclient_1.1.6-1_armhf.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_armhf.deb) |
    | i686 (32-bit x86) | [:material-download: scmclient_1.1.6-1_i386.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_i386.deb) |
    | RISC-V 64 | [:material-download: scmclient_1.1.6-1_riscv64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_riscv64.deb) |
    | PowerPC 64 LE | [:material-download: scmclient_1.1.6-1_ppc64el.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_ppc64el.deb) |
    | s390x (IBM Z) | [:material-download: scmclient_1.1.6-1_s390x.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_s390x.deb) |
    | LoongArch64 | [:material-download: scmclient_1.1.6-1_loong64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmclient/scmclient_1.1.6-1_loong64.deb) |

    ```bash
    sudo dpkg -i scmclient_1.1.6-1_amd64.deb
    ```

=== "RedHat / Fedora / openSUSE"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmclient-1.1.6-1.x86_64.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.x86_64.rpm) |
    | ARM64 (aarch64) | [:material-download: scmclient-1.1.6-1.aarch64.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.aarch64.rpm) |
    | ARMv6+ (armhf; Raspberry Pi Zero and up) | [:material-download: scmclient-1.1.6-1.armhf.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.armhf.rpm) |
    | i686 (32-bit x86) | [:material-download: scmclient-1.1.6-1.i386.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.i386.rpm) |
    | RISC-V 64 | [:material-download: scmclient-1.1.6-1.riscv64.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.riscv64.rpm) |
    | PowerPC 64 LE | [:material-download: scmclient-1.1.6-1.ppc64le.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.ppc64le.rpm) |
    | s390x (IBM Z) | [:material-download: scmclient-1.1.6-1.s390x.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.s390x.rpm) |
    | LoongArch64 | [:material-download: scmclient-1.1.6-1.loongarch64.rpm](https://repo.openscm.io/stable/redhat/scmclient-1.1.6-1.loongarch64.rpm) |

    ```bash
    sudo rpm -i scmclient-1.1.6-1.x86_64.rpm
    ```

=== "Arch Linux"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmclient-1.1.6-1-x86_64.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmclient-1.1.6-1-x86_64.pkg.tar.zst) |
    | ARM64 (aarch64) | [:material-download: scmclient-1.1.6-1-aarch64.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmclient-1.1.6-1-aarch64.pkg.tar.zst) |
    | ARMv6+ (armhf; Raspberry Pi Zero and up) | [:material-download: scmclient-1.1.6-1-armhf.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmclient-1.1.6-1-armhf.pkg.tar.zst) |
    | ppc64le | [:material-download: scmclient-1.1.6-1-ppc64le.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmclient-1.1.6-1-ppc64le.pkg.tar.zst) |
    | RISC-V 64 | [:material-download: scmclient-1.1.6-1-riscv64.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmclient-1.1.6-1-riscv64.pkg.tar.zst) |

    Install directly from the repository:

    ```bash
    sudo pacman -U https://repo.openscm.io/stable/arch/scmclient-1.1.6-1-x86_64.pkg.tar.zst
    ```

    Or install the downloaded package:

    ```bash
    sudo pacman -U scmclient-1.1.6-1-x86_64.pkg.tar.zst
    ```

=== "FreeBSD"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 (amd64) | [:material-download: scmclient-1.1.6-1-freebsd-amd64.pkg](https://repo.openscm.io/stable/freebsd/scmclient-1.1.6-1-freebsd-amd64.pkg) |

    ```bash
    pkg add scmclient-1.1.6-1-freebsd-amd64.pkg
    ```

=== "macOS"

    | Architecture | Package |
    | :--- | :--- |
    | Universal (ARM64 + x86_64) | [:material-download: scmclient_1.1.6-1_macos.pkg](https://repo.openscm.io/stable/macos/scmclient_1.1.6-1_macos.pkg) |

    Double-click the package to install, or from the terminal:

    ```bash
    sudo installer -pkg scmclient_1.1.6-1_macos.pkg -target /
    ```

=== "Windows"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmclient-1.1.6-1-x86_64.exe](https://repo.openscm.io/stable/windows/scmclient-1.1.6-1-x86_64.exe) |
    | ARM64 | [:material-download: scmclient-1.1.6-1-aarch64.exe](https://repo.openscm.io/stable/windows/scmclient-1.1.6-1-aarch64.exe) |

    Run the installer. The agent can be configured to run as a Windows Service
    during installation.

---

## Proxy (`scmproxy`)

The proxy relays the agents of a network zone that cannot reach the server
directly: install it at the zone's edge and point those agents at it. Linux
only. See [Proxies](../guide/proxies.md) for setting it up.

=== "Debian / Ubuntu"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 (amd64) | [:material-download: scmproxy_1.1.6-1_amd64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmproxy/scmproxy_1.1.6-1_amd64.deb) |
    | ARM64 (aarch64) | [:material-download: scmproxy_1.1.6-1_arm64.deb](https://repo.openscm.io/stable/debian/pool/main/s/scmproxy/scmproxy_1.1.6-1_arm64.deb) |

    ```bash
    sudo dpkg -i scmproxy_1.1.6-1_amd64.deb
    ```

=== "RedHat / Fedora / openSUSE"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmproxy-1.1.6-1.x86_64.rpm](https://repo.openscm.io/stable/redhat/scmproxy-1.1.6-1.x86_64.rpm) |
    | ARM64 (aarch64) | [:material-download: scmproxy-1.1.6-1.aarch64.rpm](https://repo.openscm.io/stable/redhat/scmproxy-1.1.6-1.aarch64.rpm) |

    ```bash
    sudo rpm -i scmproxy-1.1.6-1.x86_64.rpm
    ```

=== "Arch Linux"

    | Architecture | Package |
    | :--- | :--- |
    | x86_64 | [:material-download: scmproxy-1.1.6-1-x86_64.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmproxy-1.1.6-1-x86_64.pkg.tar.zst) |
    | ARM64 (aarch64) | [:material-download: scmproxy-1.1.6-1-aarch64.pkg.tar.zst](https://repo.openscm.io/stable/arch/scmproxy-1.1.6-1-aarch64.pkg.tar.zst) |

    ```bash
    sudo pacman -U https://repo.openscm.io/stable/arch/scmproxy-1.1.6-1-x86_64.pkg.tar.zst
    ```

=== "Docker"

    Multi-arch image (amd64, arm64): `openscm/scmproxy:1.1.6` or `openscm/scmproxy:latest`.

    ```bash
    docker pull openscm/scmproxy:1.1.6
    ```

---

## Verify Your Download

We recommend verifying the integrity of your download using SHA-256:

=== "Linux / Arch Linux"

    ```bash
    sha256sum scmclient_1.1.6-1_amd64.deb
    ```

=== "macOS"

    ```bash
    shasum -a 256 scmclient_1.1.6-1_macos.pkg
    ```

=== "Windows (PowerShell)"

    ```powershell
    Get-FileHash scmclient-1.1.6-1-x86_64.exe -Algorithm SHA256
    ```

Compare the output against the checksums published on our
[GitHub Releases](https://github.com/easysysio/OpenSCM/releases/tag/v1.1.6) page.
