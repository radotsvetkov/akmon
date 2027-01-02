class AgefVerify < Formula
  desc "Standalone offline verifier for AGEF agent-evidence bundles"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.3"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.3/agef-verify-darwin-arm64"
      sha256 "e281871f8c754060f3c93cd4b666d430aacb2492164a11f472f5c36df21de9a9"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.3/agef-verify-darwin-x86_64"
      sha256 "dda6e0ec18d2eaf8f66f064252df5bb45fd75a6a6dfb61bb641cbd3e802971b9"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.3/agef-verify-linux-x86_64"
      sha256 "53e7a9cce4f5fec71e9630310de3f1bffe1d75cb5a5e6a284c26f020beafde0e"
    end
  end

  def install
    bin.install Dir["agef-verify-*"].first => "agef-verify"
  end

  test do
    assert_match "agef-verify", shell_output("#{bin}/agef-verify --help 2>&1")
  end
end
