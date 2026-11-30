#!/usr/bin/env perl
use 5.010;
use strict;
use warnings;
use File::Temp ();

# Writes t/data/chacha20poly1305.txt: ChaCha20 keystream and Poly1305 tags
# from OpenSSL, which is not ours, and RFC 8439 AEAD rows put together here
# from those two.
#
#     perl tools/chacha-vectors.pl > t/data/chacha20poly1305.txt
#
# OpenSSL's command line has no AEAD and no XChaCha20. The aead rows are its
# ChaCha20 and its Poly1305 joined by this script as RFC 8439 section 2.8
# says, so they check our joining against a second reading of the section.

my $openssl = $ENV{OPENSSL} || 'openssl';
my $dir     = File::Temp::tempdir(CLEANUP => 1);
my $file    = "$dir/in";

sub put {
    open my $out, '>:raw', $file or die "cannot write $file: $!";
    print {$out} $_[0];
    close $out;
}

sub chacha {
    my ($key, $nonce, $counter, $data) = @_;
    return '' unless length $data;
    put($data);
    my $iv  = unpack 'H*', pack('V', $counter) . $nonce;
    my $out = `$openssl enc -chacha20 -K @{[ unpack 'H*', $key ]} -iv $iv -in "$file"`;
    die "openssl enc failed\n" if $? || length $out != length $data;
    return $out;
}

sub poly {
    my ($key, $data) = @_;
    put($data);
    my $out = `$openssl mac -macopt hexkey:@{[ unpack 'H*', $key ]} -in "$file" POLY1305`;
    $out =~ s/\s//g;
    die "openssl mac failed: $out\n" if $? || $out !~ /\A[0-9A-F]{32}\z/;
    return pack 'H*', $out;
}

sub aead {
    my ($key, $nonce, $data, $plain) = @_;
    my $one_time = chacha($key, $nonce, 0, "\0" x 32);
    my $cipher   = chacha($key, $nonce, 1, $plain);
    my $pad      = sub { "\0" x (-length($_[0]) % 16) };
    my $tag = poly($one_time, $data . $pad->($data) . $cipher . $pad->($cipher)
        . pack('V V V V', length $data, 0, length $cipher, 0));
    return $cipher . $tag;
}

sub hx { length $_[0] ? unpack 'H*', $_[0] : '-' }

my $seed = 20261128;
sub noise {
    my ($length) = @_;
    return join '', map { $seed = ($seed * 1103515245 + 12345) & 0x7fffffff; chr(($seed >> 16) & 255) } 1 .. $length;
}

say '# ChaCha20, Poly1305 and the RFC 8439 AEAD. Hex, - for empty.';
say '# From ' . (`$openssl version` =~ s/\n//r);

say '# chacha: key nonce counter input output';
for my $length (1, 63, 64, 65, 127, 128, 129, 300) {
    for my $counter (0, 1, 2, 0xfffffff0) {
        my ($key, $nonce, $data) = (noise(32), noise(12), noise($length));
        say join "\t", 'chacha', hx($key), hx($nonce), $counter, hx($data), hx(chacha($key, $nonce, $counter, $data));
    }
}

say '# poly: key message tag. First the shapes of RFC 8439 appendix A.3, which';
say '# are written to break the carries and the last reduction.';
my $r1 = "\x01" . "\0" x 15;
my $r2 = "\x02" . "\0" x 15;
my $z  = "\0" x 16;
my $f  = "\xff" x 16;
my @hard = (
    [ $r2 . $z, $f ],
    [ $r2 . $f, "\x02" . "\0" x 15 ],
    [ $r1 . $z, $f . "\xf0" . "\xff" x 15 . "\x11" . "\0" x 15 ],
    [ $r1 . $z, $f . "\xfb" . "\xfe" x 15 . "\x01" x 16 ],
    [ $r2 . $z, "\xfd" . "\xff" x 15 ],
    [ "\x01" . "\0" x 7 . "\x04" . "\0" x 7 . $z,
      pack('H*', 'e33594d7505e43b90000000000000000' . '3394d7505e4379cd0100000000000000'
               . '00000000000000000000000000000000' . '01000000000000000000000000000000') ],
    [ "\x01" . "\0" x 7 . "\x04" . "\0" x 7 . $z,
      pack('H*', 'e33594d7505e43b90000000000000000' . '3394d7505e4379cd0100000000000000'
               . '00000000000000000000000000000000') ],
    [ $f . $f, $f x 4 ],
    [ $f . $f, $f x 4 . "\xff" ],
    [ $f . $z, "\xfb" . "\xff" x 15 ],
    [ $f . $z, "\xfa" . "\xff" x 15 ],
    [ $f . $z, $f x 64 ],
);
say join "\t", 'poly', hx($_->[0]), hx($_->[1]), hx(poly(@$_)) for @hard;
for my $length (0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 255, 256, 257, 1000) {
    my ($key, $data) = (noise(32), noise($length));
    say join "\t", 'poly', hx($key), hx($data), hx(poly($key, $data));
}

say '# aead: key nonce data plaintext sealed (ciphertext then tag)';
for my $length (0, 1, 15, 16, 17, 63, 64, 65, 200) {
    for my $extra (0, 1, 12, 16, 17) {
        my ($key, $nonce, $data, $plain) = (noise(32), noise(12), noise($extra), noise($length));
        say join "\t", 'aead', hx($key), hx($nonce), hx($data), hx($plain), hx(aead($key, $nonce, $data, $plain));
    }
}
