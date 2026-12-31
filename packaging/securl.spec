# Go already strips the binary; native binutils cannot process a cross-built ELF.
%global debug_package %{nil}
%global __strip /bin/true
%global __objdump /bin/true

Name: securl
Version: %{_securl_version}
Release: %{_securl_release}
Summary: Secure URL requestor for AI agents
License: MIT AND LGPL-3.0-or-later AND MPL-2.0 AND BSD-3-Clause AND ISC AND Apache-2.0
URL: https://github.com/LeafAI/securl
Requires: openssh-clients, ca-certificates, systemd, dbus, util-linux, glibc-common

%description
Human-mediated login and an encrypted credential vault for MCP clients.
Includes a per-user systemd daemon, started locked at login, never as root.

%install
mkdir -p "%{buildroot}"
cp -a "%{_securl_payload}/." "%{buildroot}/"

%posttrans
/usr/libexec/securl/user-service restart

%preun
if [ "$1" -eq 0 ]; then
    /usr/libexec/securl/user-service stop
fi

%files
/usr/bin/securl
/usr/lib/systemd/user/securl.service
/usr/lib/systemd/user/default.target.wants/securl.service
%dir /usr/libexec/securl
/usr/libexec/securl/user-service
%dir /usr/share/doc/securl
%license /usr/share/doc/securl/LICENSE
%doc /usr/share/doc/securl/README.md
%doc /usr/share/doc/securl/THIRD_PARTY_NOTICES.md
