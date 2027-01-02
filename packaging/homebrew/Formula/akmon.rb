class Akmon < Formula
  desc "Tamper-evident evidence and verification layer for AI agents"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.3"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.3/akmon-darwin-arm64"
      sha256 "4be35a5190f85123d1b52f672abd337e4dbb9d9f205b51d7a0516c72447b9c29"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.3/akmon-darwin-x86_64"
      sha256 "ccf16cf65e35adeb9be8c2e11ef3f5caef236d104a9293de0cdf4b740a7c1e4c"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.3/akmon-linux-x86_64"
      sha256 "4045d59ac655cf9e5498ee4fdd3ad5c504eba5e1d6d82d8ee23c8de51be9d9aa"
    end
  end

  def install
    bin.install Dir["akmon-*"].first => "akmon"
  end

  test do
    assert_match "3.1.3", shell_output("#{bin}/akmon --version")
  end
end
