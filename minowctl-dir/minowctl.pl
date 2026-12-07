#!/usr/bin/env perl
# Copyright (c) 2025 Todd T. Fries <todd@fries.net>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

# minowctl - make and list minow credentials
# ISC License

use strict;
use warnings;
use Fcntl qw(O_RDONLY O_WRONLY O_CREAT O_EXCL LOCK_EX);
use File::Basename qw(basename dirname);
use Getopt::Long qw(GetOptions);
use IO::Handle;

my $AK_LEN = 20;
my $SK_LEN = 40;
my $AK_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
# No ':' (the credential= separator) and nothing the conf parser trims or
# treats specially: no white space, no '#', no CR/LF.
my $SK_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    . "0123456789/+";

my $conf = $ENV{OBJD_CONF} // "/etc/minow.conf";
my $add = 0;

sub fail {
    my ($msg) = @_;
    print STDERR "minowctl: $msg\n";
    exit 1;
}

sub usage {
    my ($rc) = @_;
    print <<EOF;
usage: minowctl keygen [--add] [--conf path]
       minowctl list [--conf path]

Commands:
  keygen     Print a new access key (20 chars, A-Z0-9) and secret
             (40 chars, A-Za-z0-9/+) as a credential= line, plus the
             rclone access_key_id and secret_access_key values
  list       List the access keys in the conf file (never the secrets)

Options:
  --add              keygen: append the new credential= line to the conf
  --conf path        conf file (default: \$OBJD_CONF or /etc/minow.conf)
  -h, --help         Show this help

objd reads the conf once at startup; restart objd after --add.
EOF
    exit $rc;
}

GetOptions(
    'add'    => \$add,
    'conf=s' => \$conf,
    'help|h' => sub { usage(0) },
) or usage(1);

my $cmd = shift @ARGV // "";
usage(1) if @ARGV;

if ($cmd eq "keygen") {
    do_keygen();
} elsif ($cmd eq "list") {
    fail("--add is only for keygen") if $add;
    do_list();
} else {
    usage(1);
}
exit 0;

# --- random -----------------------------------------------------------

# n chars from $alphabet, from /dev/urandom (arc4random on OpenBSD).
# Rejection sampling: a byte is used only if it is below the largest
# multiple of the alphabet size that fits in 256, so every character is
# equally likely.
sub rand_string {
    my ($alphabet, $n) = @_;
    my $alen = length($alphabet);
    my $limit = 256 - (256 % $alen);
    my $out = "";
    sysopen(my $fh, "/dev/urandom", O_RDONLY)
        or fail("open /dev/urandom: $!");
    while (length($out) < $n) {
        my $buf = "";
        my $got = sysread($fh, $buf, 64);
        fail("read /dev/urandom: $!") if !defined $got || $got == 0;
        for my $b (unpack("C*", $buf)) {
            next if $b >= $limit;
            $out .= substr($alphabet, $b % $alen, 1);
            last if length($out) == $n;
        }
    }
    close($fh);
    return $out;
}

# --- conf parsing -------------------------------------------------------

# Same rules as load_conf() in acl/acl.pl: blank lines and # comments are
# skipped, split on the first '=', white space around name and value is
# trimmed, credential=ACCESSKEY:SECRET split on the first colon. Returns
# the access keys in file order, with duplicates collapsed.
sub conf_access_keys {
    my ($text) = @_;
    my (@aks, %seen);
    for my $line (split /\n/, $text, -1) {
        $line =~ s/\r\z//;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq "" || $line =~ /\A#/;
        my ($var, $val) = split /=/, $line, 2;
        next unless defined $val;
        $var =~ s/\s+\z//;
        $val =~ s/\A\s+//;
        next unless $var eq "credential";
        my ($ak, $sk) = split /:/, $val, 2;
        next if !defined $sk || $ak eq "" || $sk eq "" || $ak =~ m{[/,\s]};
        push @aks, $ak unless $seen{$ak}++;
    }
    return @aks;
}

sub read_conf {
    my ($path) = @_;
    my @lst = lstat($path);
    if (!@lst) {
        return (undef, undef) if $!{ENOENT};
        fail("lstat $path: $!");
    }
    fail("$path is a symbolic link; give the real file with --conf")
        if -l _;
    fail("$path is not a regular file") unless -f _;
    sysopen(my $fh, $path, O_RDONLY) or fail("open $path: $!");
    my $text = "";
    while (1) {
        my $got = sysread($fh, my $chunk, 65536);
        fail("read $path: $!") unless defined $got;
        last if $got == 0;
        $text .= $chunk;
    }
    my @st = stat($fh);
    close($fh);
    return ($text, \@st);
}

# --- commands -----------------------------------------------------------

sub do_keygen {
    my $ak = rand_string($AK_ALPHABET, $AK_LEN);
    my $sk = rand_string($SK_ALPHABET, $SK_LEN);
    fail("internal: bad access key")
        unless $ak =~ /\A[A-Z0-9]{$AK_LEN}\z/;
    fail("internal: bad secret")
        unless $sk =~ m{\A[A-Za-z0-9/+]{$SK_LEN}\z};

    if ($add) {
        add_credential($conf, $ak, $sk);
    }
    print "credential=$ak:$sk\n";
    print "\n";
    print "# rclone.conf\n";
    print "access_key_id = $ak\n";
    print "secret_access_key = $sk\n";
}

sub do_list {
    my ($text) = read_conf($conf);
    if (!defined $text) {
        print STDERR "minowctl: $conf does not exist\n";
        exit 1;
    }
    my @aks = conf_access_keys($text);
    print "$_\n" for @aks;
    if (!@aks) {
        print STDERR "minowctl: no credential= in $conf\n";
        exit 1;
    }
}

# Append credential=$ak:$sk to $path by writing the whole new content to a
# temp file in the same directory, fsync, then rename over $path. The
# directory is locked while this runs so two minowctl runs cannot lose
# each other's line. Mode is set to 0600; when run as root the owner
# becomes root (keeping the file's group, or wheel for a new file).
sub add_credential {
    my ($path, $ak, $sk) = @_;
    my $dir = dirname($path);
    my $base = basename($path);

    sysopen(my $dirfh, $dir, O_RDONLY)
        or fail("open directory $dir: $!");
    flock($dirfh, LOCK_EX) or fail("lock $dir: $!");

    my ($text, $st) = read_conf($path);
    my $exists = defined $text;
    $text //= "";

    if (grep { $_ eq $ak } conf_access_keys($text)) {
        fail("access key $ak already exists in $path; "
            . "nothing written, run keygen again");
    }

    my $new = $text;
    $new .= "\n" if $new ne "" && $new !~ /\n\z/;
    $new .= "credential=$ak:$sk\n";

    # Temp file in the same directory so rename(2) is atomic.
    my ($tmp, $tfh);
    for (1 .. 16) {
        $tmp = "$dir/.$base.minowctl." . rand_string($AK_ALPHABET, 12);
        if (sysopen($tfh, $tmp, O_WRONLY | O_CREAT | O_EXCL, 0600)) {
            last;
        }
        fail("create temp in $dir: $!") unless $!{EEXIST};
        undef $tfh;
    }
    fail("cannot create a temp file in $dir") unless $tfh;

    my $ok = eval {
        my $off = 0;
        while ($off < length($new)) {
            my $n = syswrite($tfh, $new, length($new) - $off, $off);
            die "write $tmp: $!\n" if !defined $n || $n == 0;
            $off += $n;
        }
        chmod 0600, $tmp or die "chmod 0600 $tmp: $!\n";
        if ($> == 0) {
            my $gid;
            if ($exists) {
                $gid = $st->[5];
            } else {
                my @w = getgrnam("wheel");
                $gid = @w ? $w[2] : 0;
            }
            chown 0, $gid, $tmp or die "chown root $tmp: $!\n";
        } elsif ($exists && ($st->[4] != $> || $st->[5] != $))) {
            printf STDERR "minowctl: warning: %s is owned by uid %d gid %d; "
                . "the new file will be owned by uid %d gid %d. "
                . "Run minowctl as root to keep root ownership\n",
                $path, $st->[4], $st->[5], $>, $);
        }
        $tfh->sync or die "fsync $tmp: $!\n";
        close($tfh) or die "close $tmp: $!\n";
        rename($tmp, $path) or die "rename $tmp to $path: $!\n";
        1;
    };
    if (!$ok) {
        my $err = $@ || "unknown error";
        close($tfh);
        unlink $tmp;
        $err = "minowctl: $err" unless $err =~ /\Aminowctl: /;
        die $err;
    }
    # Make the rename durable. Some systems refuse fsync on a directory
    # handle; the rename itself has already happened.
    $dirfh->sync;
    close($dirfh);

    my @nst = lstat($path);
    printf STDERR "minowctl: added access key %s to %s (mode %04o, "
        . "uid %d gid %d)\n", $ak, $path, $nst[2] & 07777, $nst[4], $nst[5];
    print STDERR "minowctl: restart objd to pick it up; it reads the conf "
        . "once at startup and SIGHUP does not reload credentials\n";
}
