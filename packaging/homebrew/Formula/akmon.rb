class Akmon < Formula
  desc "Tamper-evident evidence and verification layer for AI agents"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.2"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.2/akmon-darwin-arm64"
      sha256 "e6cff52a4b58b0da55cb2385bc9ee0ff78da9ddf9d8d744ff83e7c5cb5c52ec2"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.2/akmon-darwin-x86_64"
      sha256 "15e4eece0ed26108641ff6aee45a9282506ef5e916c8ac4befcf54e6211814f7"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.2/akmon-linux-x86_64"
      sha256 "aaaebf048448f92351e6cfb84f7408a83f22f7ed0d2a425af6317c902a928f65"
    end
  end

  def install
    bin.install Dir["akmon-*"].first => "akmon"
  end

  test do
    assert_match "3.1.2", shell_output("#{bin}/akmon --version")
  end
end
