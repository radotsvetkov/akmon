class AgefVerify < Formula
  desc "Standalone offline verifier for AGEF agent-evidence bundles"
  homepage "https://github.com/radotsvetkov/akmon"
  version "3.1.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.1/agef-verify-darwin-arm64"
      sha256 "a031c4948d5308e0d4a41f85d6e048f6602eae9ac7eb725d5f7acf8059844c34"
    end
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.1/agef-verify-darwin-x86_64"
      sha256 "177fb705da7d9b140982f8bb217c32e600b68eebea8bec875d48b096ccb735dc"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/radotsvetkov/akmon/releases/download/v3.1.1/agef-verify-linux-x86_64"
      sha256 "3d26c0d24e6838e4647e51690ac515dc9faffd9c588513a17bf16c60633a60d1"
    end
  end

  def install
    bin.install Dir["agef-verify-*"].first => "agef-verify"
  end

  test do
    assert_match "agef-verify", shell_output("#{bin}/agef-verify --help 2>&1")
  end
end
