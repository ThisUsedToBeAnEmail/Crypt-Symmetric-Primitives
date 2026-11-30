#!/usr/bin/env perl
use 5.010;
use strict;
use warnings;

# Writes t/data/argon2id.txt: Argon2id tags from OpenSSL's implementation,
# which is not ours.
#
#     perl tools/argon2id-vectors.pl > t/data/argon2id.txt
#
# Needs OpenSSL 3.2 or later as `openssl`, or named in $OPENSSL.

my $openssl = $ENV{OPENSSL} || 'openssl';
my $version = `$openssl version`;
die "no openssl\n" unless $version =~ /^OpenSSL (\d+)\.(\d+)/ && ($1 > 3 || ($1 == 3 && $2 >= 2));

sub tag {
    my (%in) = @_;
    my @opt = (
        "hexpass:$in{password}", "hexsalt:$in{salt}",
        "iter:$in{passes}", "memcost:$in{memory}", "lanes:$in{lanes}", 'threads:1',
    );
    push @opt, "hexsecret:$in{secret}" if length $in{secret};
    push @opt, "hexad:$in{data}"       if length $in{data};
    my $command = join ' ', $openssl, 'kdf', '-keylen', $in{bytes}, (map { "-kdfopt $_" } @opt), 'ARGON2ID', '2>&1';
    my $out = `$command`;
    $out =~ s/[:\s]//g;
    die "openssl said: $out\nfor: $command\n" unless $out =~ /\A[0-9A-F]{@{[ 2 * $in{bytes} ]}}\z/;
    return lc $out;
}

sub tohex { unpack 'H*', $_[0] }
sub row {
    my ($note, %in) = @_;
    $in{lanes}  //= 1;
    $in{bytes}  //= 32;
    $in{secret} //= '';
    $in{data}   //= '';
    say "# $note";
    say join "\t", @in{qw(memory passes lanes bytes)},
        (map { length $in{$_} ? $in{$_} : '-' } qw(password salt secret data)), tag(%in);
}

my $password = tohex('correct horse battery staple');
my $salt     = tohex('0123456789abcdef');
my %base     = (password => $password, salt => $salt, memory => 64, passes => 2);

say "# Argon2id version 1.3 from $version" =~ s/\n//r;
say '# memory passes lanes bytes password salt secret data tag, hex, - for empty';

row('RFC 9106 section 5.3', memory => 32, passes => 3, lanes => 4, bytes => 32,
    password => '01' x 32, salt => '02' x 16, secret => '03' x 8, data => '04' x 12);

row('one lane', %base);
row('one lane, one pass', %base, passes => 1);
row('one lane, three passes', %base, passes => 3);
row('one lane, four passes', %base, passes => 4);
row('the least memory for one lane', %base, memory => 8);
row('the least memory for three lanes', %base, memory => 24, lanes => 3);
row('memory not a multiple of four', %base, memory => 9);
row('memory not a multiple of four', %base, memory => 11, passes => 1);
row('memory not a multiple of four lanes', %base, memory => 37, lanes => 4);
row('memory not a multiple of four lanes', %base, memory => 67, lanes => 3, passes => 3);
row('two lanes', %base, lanes => 2);
row('eight lanes', %base, lanes => 8, memory => 128);
row('segments past one address block', %base, memory => 1024);
row('segments past two address blocks, two lanes', %base, memory => 2500, lanes => 2, passes => 3);
row("a tag of $_ bytes", %base, bytes => $_) for 4, 5, 31, 63, 64, 65, 96, 97, 128, 200;
row('a secret', %base, secret => tohex('pepper'));
row('data', %base, data => tohex('context'));
row('a secret and data', %base, secret => tohex('pepper'), data => tohex('context'), lanes => 2);
row('an empty password', %base, password => '');
row('a one byte password', %base, password => '00');
row('a password longer than a hash block', %base, password => tohex('p' x 200));
row('a salt of 8 bytes', %base, salt => tohex('saltsalt'));
row('a salt of 64 bytes', %base, salt => tohex('s' x 64));
row('a 64 byte secret and 300 bytes of data', %base, secret => tohex('k' x 64), data => tohex('d' x 300));
