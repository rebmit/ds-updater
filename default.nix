{
  system ? builtins.currentSystem,
  pkgs ? import (import ./inputs.nix).nixpkgs { inherit system; },
}:

let
  inherit (pkgs) lib;
in
pkgs.buildGoModule (finalAttrs: {
  name = "ds-updater";

  __structuredAttrs = true;
  strictDeps = true;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./cmd
      ./internal
      ./go.mod
      ./go.sum
    ];
  };

  vendorHash = lib.fileContents ./go.mod.sri;

  ldflags = [
    "-s"
    "-w"
  ];

  meta = {
    description = "Automated DNSSEC DS record updater polling validated CDS records (RFC 7344 / RFC 8078)";
    homepage = "https://github.com/rebmit/ds-updater";
    license = lib.licenses.mit;
    maintainers = with lib.maintainers; [ rebmit ];
    mainProgram = "ds-updater";
  };
})
