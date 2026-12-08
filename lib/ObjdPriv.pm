package ObjdPriv;

# Privilege drop shared by objd and its children (net, acl, storage, log).
# ISC License

use strict;
use warnings;
use POSIX qw(setuid setgid getpwnam);

# plan($euid, $target_uid): decide what to do before touching credentials.
#   "drop"  euid is 0: drop to the configured user (fail hard on error).
#   "skip"  not root, and euid is already the configured user's uid.
#   "fail"  not root, and the configured user is somebody else.
sub plan {
    my ($euid, $target_uid) = @_;
    return "drop" if $euid == 0;
    return "skip" if $euid == $target_uid;
    return "fail";
}

sub _groups_are {
    my ($gid) = @_;
    my @g = split ' ', $);
    shift @g;
    return !grep { $_ != $gid } @g;
}

# drop_privileges($user, $who): $who prefixes messages ("objd", "net", ...).
# Dies with a clear message when the process cannot run as $user.
sub drop_privileges {
    my ($user, $who) = @_;
    $who //= "objd";
    my @pw = getpwnam($user) or die "$who: user $user not found\n";
    my $plan = plan($>, $pw[2]);

    if ($plan eq "fail") {
        die "$who: running as uid $>, but the configured user $user is uid "
            . "$pw[2]; only root can switch users. Start objd as root or "
            . "set OBJD_USER to the current user\n";
    }
    if ($plan eq "skip") {
        print STDERR "$who: privilege drop skipped: not root, already "
            . "running as $user (uid $>)\n";
        return "skip";
    }

    # Root. Supplementary groups first: the daemon starts as root and still
    # carries root's groups (wheel, ...) until setgroups replaces them;
    # setgid and setuid alone leave them in place. Then gid, then uid.
    $) = "$pw[3] $pw[3]";
    die "$who: setgroups: $!\n" unless _groups_are($pw[3]);
    setgid($pw[3]) or die "$who: setgid: $!\n";
    setuid($pw[2]) or die "$who: setuid: $!\n";
    $> == $pw[2] && $< == $pw[2] or die "$who: still uid $< euid $> after "
        . "dropping to $user\n";
    print STDERR "$who: dropped privileges to $user\n";
    return "drop";
}

# check_can_run_as($user, $who): for the parent before it launches children,
# so a refusal leaves no child processes behind. Dies on "fail".
sub check_can_run_as {
    my ($user, $who) = @_;
    $who //= "objd";
    my @pw = getpwnam($user) or die "$who: user $user not found\n";
    if (plan($>, $pw[2]) eq "fail") {
        die "$who: running as uid $>, but the configured user $user is uid "
            . "$pw[2]; only root can switch users. Start objd as root or "
            . "set OBJD_USER to the current user\n";
    }
    return 1;
}

1;
