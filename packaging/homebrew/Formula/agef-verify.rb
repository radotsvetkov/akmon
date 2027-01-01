class AgefVerify < Formula
  desc "Standalone offline verifier for AGEF agent-evidence bundles"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.0/agef-verify-darwin-arm64"
      sha256 "84ae0860f1ee7392ebfe72e4b4c3aa35a2d6ab47be2574e58ac2b017641f078f"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.0/agef-verify-darwin-x86_64"
      sha256 "b006377760f974e4569996b6aec6c845ff1e97477d5d2c234c71197ac6401523"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.0/agef-verify-linux-x86_64"
      sha256 "bbc808e2d01c96c2764da2b913bdc11c3446883bc62a4e029186201851ea336f"
    end
  end

  def install
    bin.install Dir["agef-verify-*"].first => "agef-verify"
  end

  test do
    assert_match "agef-verify", shell_output("#{bin}/agef-verify --help 2>&1")
  end
end
