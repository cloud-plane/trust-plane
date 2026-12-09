# SPDX-License-Identifier: Apache-2.0
#
# Documentation site (mdBook). Sources stay Hugo-flavoured Markdown in docs/
# (front matter, directory-style links); this stages a copy, rewrites those for
# mdBook, adds the generated options reference and builds the HTML.
{
  self,
  lib,
  pkgs,
}:
let
  # Full NixOS evaluation: option defaults refer to config.networking etc.
  # Only trust.* options are rendered.
  eval = lib.nixosSystem {
    modules = [
      self.nixosModules.default
      { nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system; }
    ];
  };

  optionsDoc = pkgs.nixosOptionsDoc {
    inherit (eval) options;
    transformOptions =
      o:
      o
      // {
        visible = o.visible && lib.hasPrefix "trust." (lib.concatStringsSep "." o.loc);
        declarations = map (d: lib.removePrefix "${toString self}/" (toString d)) o.declarations;
      };
    warningsAreErrors = false;
  };

  optionsPage = pkgs.runCommand "trust-plane-options.md" { } ''
    {
      echo "# NixOS options (\`trust.*\`)"
      echo
      echo "Generated from the module declarations."
      echo
      cat ${optionsDoc.optionsCommonMark}
    } > $out
  '';

  stageScript = ./stage.sh;

  # Copy of the repo parts the staging script reads, from the flake source.
  staged =
    pkgs.runCommand "trust-plane-book-src"
      {
        nativeBuildInputs = [
          pkgs.bash
          pkgs.gawk
          pkgs.gnused
          pkgs.findutils
        ];
      }
      ''
        bash ${stageScript} ${self} $out ${optionsPage}
      '';

  serve = pkgs.writeShellApplication {
    name = "docs-serve";
    runtimeInputs = with pkgs; [
      bash
      coreutils
      findutils
      gawk
      git
      gnused
      inotify-tools
      mdbook
      procps
      rsync
    ];
    text = ''
      export STAGE_SH=${stageScript}
      export TRUST_OPTIONS_PAGE=${optionsPage}
      exec bash ${./serve.sh} "$@"
    '';
  };
in
{
  inherit staged serve;

  site = pkgs.stdenvNoCC.mkDerivation {
    name = "trust-plane-docs";
    src = staged;
    nativeBuildInputs = [ pkgs.mdbook ];
    buildPhase = "mdbook build --dest-dir out";
    installPhase = "cp -r out $out";
  };

  lint =
    pkgs.runCommand "trust-plane-docs-lint"
      {
        nativeBuildInputs = [
          pkgs.bash
          pkgs.gnugrep
          pkgs.gnused
          pkgs.findutils
        ];
      }
      ''
        bash ${./lint.sh} ${self} ${staged}/src
        touch $out
      '';
}
