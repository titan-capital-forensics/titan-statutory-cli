# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

%global srcname titan-statutory-gate

Name:           python-%{srcname}
Version:        0.2.1
Release:        1%{?dist}
Summary:        Zero-dependency statutory applicability diagnostics CLI

License:        MIT
URL:            https://titancapitalforensics.com
Source0:        %{srcname}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3-devel
BuildRequires:  pyproject-rpm-macros
BuildRequires:  python3-setuptools
BuildRequires:  python3-pip
BuildRequires:  python3-wheel

%global _description %{expand:
TITAN Statutory Gate CLI provides zero-dependency statutory applicability
diagnostics and pure-Python RFC 8032 Ed25519 signature verification.}

%description %_description

%package -n python3-%{srcname}
Summary:        %{summary}

%description -n python3-%{srcname} %_description

%prep
%autosetup -n %{srcname}-%{version}
sed -i '1{/^#!/d}' titan_statutory/cli.py

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files titan_statutory

%check
PYTHONPATH=%{buildroot}%{python3_sitelib}:. %{python3} -W error -m unittest -v tests.test_cli.TestTitanStatutoryCLI.test_reject_nonfinite_json_constants tests.test_cli.TestTitanStatutoryCLI.test_validate_endpoint_blocks_invalid_scheme tests.test_cli.TestTitanStatutoryCLI.test_ed25519_rfc8032_vector1_and_tamper_rejection tests.test_cli.TestTitanStatutoryCLI.test_parse_bounded_numeric_and_hs_code tests.test_cli.TestTitanStatutoryCLI.test_ed25519_rejects_malleable_high_s_and_bad_base64 tests.test_cli.TestTitanStatutoryCLI.test_validate_endpoint_blocks_non_loopback_http

%files -n python3-%{srcname} -f %{pyproject_files}
%license LICENSE
%doc README.md CHANGELOG.md
%{_bindir}/titan-statutory
%{_bindir}/check-cbam
%{_bindir}/check-179d
%{_bindir}/check-einvoice
%{_bindir}/check-qfzp
%{_bindir}/titan-statutory-catalog

%changelog
* Tue Dec 01 2026 TITAN Capital Forensics LLC <audit@titancapitalforensics.com> - 0.2.1-1
- Initial Fedora 42 noarch RPM specification for titan-statutory-gate v0.2.1.
