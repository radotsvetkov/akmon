class AgefVerify < Formula
  desc "Standalone offline verifier for AGEF agent-evidence bundles"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.2"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.2/agef-verify-darwin-arm64"
      sha256 "468f1671eab903ee5774f8c3470e2e16cd5cd7be472e53f293df753517147d63"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.2/agef-verify-darwin-x86_64"
      sha256 "da3c18f9fabe5b9be1e6ed3beb2f3a395e29da3aa4667714a3dabe0a108045b2"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.2/agef-verify-linux-x86_64"
      sha256 "d574ae5b130c92c0c97aa9e65d6b4f79b9fdfa421a250a7a94f32dc084c7367c"
    end
  end

  def install
    bin.install Dir["agef-verify-*"].first => "agef-verify"
  end

  test do
    assert_match "agef-verify", shell_output("#{bin}/agef-verify --help 2>&1")
  end
end
