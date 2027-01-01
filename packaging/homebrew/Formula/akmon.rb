class Akmon < Formula
  desc "Tamper-evident evidence and verification layer for AI agents"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.1/akmon-darwin-arm64"
      sha256 "8015d93d75aac293b4694dc3ca6d273dab078ea3c9768d620f87c27e152713a0"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.1/akmon-darwin-x86_64"
      sha256 "85a1ddedf1d091fae42936956a5cc94b6482b397926165bdd1b35ef4a2082312"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.1/akmon-linux-x86_64"
      sha256 "950d265f9316dbb58e7dac624141a60f45185b3a5ae886bd25f4976f3ae45ef7"
    end
  end

  def install
    bin.install Dir["akmon-*"].first => "akmon"
  end

  test do
    assert_match "3.1.1", shell_output("#{bin}/akmon --version")
  end
end
