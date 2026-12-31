#!/usr/bin/env python3
"""Generate Homebrew Formula (nullgate.rb) and Scoop Manifest (nullgate.json) from SHA256SUMS.txt."""

import argparse
import json
from pathlib import Path


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            filename = parts[-1].lstrip("*")
            sums[filename] = digest
    return sums


def render_homebrew_formula(version: str, repo: str, sums: dict[str, str]) -> str:
    tag = version if version.startswith("v") else f"v{version}"
    clean_ver = tag.lstrip("v")
    base = f"https://github.com/{repo}/releases/download/{tag}"

    mac_arm = sums["nullgate-macos-aarch64.tar.gz"]
    mac_x64 = sums["nullgate-macos-x86_64.tar.gz"]
    lin_arm = sums["nullgate-linux-aarch64.tar.gz"]
    lin_x64 = sums["nullgate-linux-x86_64.tar.gz"]

    return f"""class Nullgate < Formula
  desc "High-performance Rust AI agent security firewall, universal LLM gateway, and MCP auditor"
  homepage "https://github.com/{repo}"
  version "{clean_ver}"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "{base}/nullgate-macos-aarch64.tar.gz"
      sha256 "{mac_arm}"
    else
      url "{base}/nullgate-macos-x86_64.tar.gz"
      sha256 "{mac_x64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "{base}/nullgate-linux-aarch64.tar.gz"
      sha256 "{lin_arm}"
    else
      url "{base}/nullgate-linux-x86_64.tar.gz"
      sha256 "{lin_x64}"
    end
  end

  def install
    bin.install "nullgate"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/nullgate --version")
  end
end
"""


def render_scoop_manifest(version: str, repo: str, sums: dict[str, str]) -> dict:
    tag = version if version.startswith("v") else f"v{version}"
    clean_ver = tag.lstrip("v")
    win_zip = "nullgate-windows-x86_64.zip"
    return {
        "version": clean_ver,
        "description": "High-performance Rust AI agent security firewall, universal LLM gateway, and MCP auditor",
        "homepage": f"https://github.com/{repo}",
        "license": "Apache-2.0",
        "architecture": {
            "64bit": {
                "url": f"https://github.com/{repo}/releases/download/{tag}/{win_zip}",
                "hash": sums[win_zip],
            }
        },
        "bin": "nullgate.exe",
        "checkver": {"github": f"https://github.com/{repo}"},
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"https://github.com/{repo}/releases/download/v$version/{win_zip}",
                    "hash": {"url": "$baseurl/SHA256SUMS.txt"},
                }
            }
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Homebrew and Scoop release manifests.")
    parser.add_argument("--version", required=True, help="Release tag or semver (e.g. v5.3.0)")
    parser.add_argument("--repo", default="Moji-Ny/nullgate", help="GitHub owner/repo")
    parser.add_argument("--checksums", required=True, type=Path, help="Path to SHA256SUMS.txt")
    parser.add_argument("--out-dir", required=True, type=Path, help="Directory to write nullgate.rb and nullgate.json")
    args = parser.parse_args()

    sums = parse_checksums(args.checksums)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    formula = render_homebrew_formula(args.version, args.repo, sums)
    (args.out_dir / "nullgate.rb").write_text(formula, encoding="utf-8")

    scoop = render_scoop_manifest(args.version, args.repo, sums)
    (args.out_dir / "nullgate.json").write_text(
        json.dumps(scoop, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Generated {args.out_dir / 'nullgate.rb'} and {args.out_dir / 'nullgate.json'}")


if __name__ == "__main__":
    main()
