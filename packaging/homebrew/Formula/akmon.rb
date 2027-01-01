class Akmon < Formula
  desc "Tamper-evident evidence and verification layer for AI agents"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.0/akmon-darwin-arm64"
      sha256 "56cb0665a6fc94484c2580b36c50fdf8a5612b15c2e28a5548664de87ddb056f"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.0/akmon-darwin-x86_64"
      sha256 "f2dbf85c49e6ab74d5711cc380a8fa01261574d10533551d6efa361fd8ad3aff"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.0/akmon-linux-x86_64"
      sha256 "ab0ca0f9b7248251f588f9c0583237f9c7f1c2c2184ab8d03f87fef320ea5463"
    end
  end

  def install
    bin.install Dir["akmon-*"].first => "akmon"
  end

  test do
    assert_match "3.1.0", shell_output("#{bin}/akmon --version")
  end
end
