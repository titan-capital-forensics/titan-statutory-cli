# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT
{
  description = "TITAN Statutory Gate CLI — Zero-dependency statutory applicability diagnostics";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/ac62194c3917d5f474c1a844b6fd6da2db95077d";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          titan-statutory-gate = pkgs.python3Packages.callPackage ./packaging/nixpkgs/package.nix {
            src = self;
          };
        in
        {
          inherit titan-statutory-gate;
          default = titan-statutory-gate;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.titan-statutory-gate}/bin/titan-statutory";
        };
      });

      checks = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          pkg = self.packages.${system}.titan-statutory-gate;
        in
        {
          package = pkg;
          cli-smoke = pkgs.runCommand "titan-statutory-cli-smoke" {
            nativeBuildInputs = [ pkg ];
          } ''
            titan-statutory --version > "$out"
            titan-statutory --help > /dev/null
            grep -q "0.2.1" "$out"
          '';
        });
    };
}
