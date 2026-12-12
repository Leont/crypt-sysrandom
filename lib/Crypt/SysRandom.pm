package Crypt::SysRandom;

use strict;
use warnings;

use Exporter 'import';
our @EXPORT_OK = qw/random_bytes random_hex random_base64 random_base64url random_uuid random_integer random_number/;
our %EXPORT_TAGS = (all => \@EXPORT_OK);

use Carp ();
use Config ();
use Errno ();
use MIME::Base64 3.11 ();

my $rtl_gen_random = 'INT SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength)';

use constant UV_SIZE => $Config::Config{uvsize};

if (eval { require Crypt::SysRandom::XS }) {
	*random_bytes = \&Crypt::SysRandom::XS::random_bytes;
} elsif (my $genrand = eval { require Win32::API; Win32::API->new('advapi32', $rtl_gen_random) }) {
	sub random_bytes_win32 {
		my ($count) = @_;
		return '' if $count <= 0;
		Carp::croak("Can't produce so much randomness") if $count > 0xFFFF_FFFF;
		my $buffer = chr(0) x $count;
		$genrand->Call($buffer, $count) or Carp::croak("Could not read random bytes");
		return $buffer;
	}
	*random_bytes = \&random_bytes_win32;
} elsif (open my $fh, '<:raw', '/dev/urandom') {
	sub random_bytes_urandom {
		my ($count) = @_;
		my ($result, $offset) = ('', 0);
		while ($offset < $count) {
			my $read = sysread $fh, $result, $count - $offset, $offset;
			next if not defined $read and $!{EINTR};
			Carp::croak("Could not read random bytes") if not defined $read or $read == 0;
			$offset += $read;
		}
		return $result;
	}
	*random_bytes = \&random_bytes_urandom;
} else {
	die "No source of randomness found, consider installing Crypt::SysRandom::XS";
}

delete @Crypt::SysRandom::{qw(random_bytes_win32 random_bytes_urandom)};

sub random_hex {
	return unpack 'H*', random_bytes(@_);
}

sub random_base64 {
	return MIME::Base64::encode_base64(random_bytes(@_), '');
}

sub random_base64url {
	return MIME::Base64::encode_base64url(random_bytes(@_));
}

sub random_uuid {
	my $random = random_bytes(16);
	vec($random, 35, 2) = 2; # Variant marker, must be 2 per RFC 9562
	vec($random, 13, 4) = 4; # Version marker, we're doing UUIDv4
	return join '-', unpack 'H8H4H4H4H12', $random;
}

sub random_integer {
	my ($max) = @_;
	Carp::croak('Max must be bigger than 0') if $max < 1;
	Carp::croak('Max must fit in an integer') if $max > ~0;
	Carp::croak('Max must be an integer') if int $max != $max;
	my $threshold = (~0 - $max + 1) % $max;
	do {
		my $full_int = unpack "J", random_bytes(UV_SIZE);
		return $full_int % $max if $full_int >= $threshold;
	} while (1);
}

sub random_number {
	my ($max) = @_;
	my $full_int = unpack "J", random_bytes(UV_SIZE);
	return $full_int / (~0 + 1) * $max;
}

1;

# ABSTRACT: Perl interface to system randomness

=head1 SYNOPSIS

 use Crypt::SysRandom 'random_bytes';
 my $random = random_bytes(16);

=head1 DESCRIPTION

This module uses whatever interface is available to procure cryptographically random data from the system. All functions are optionally exported.

=func random_bytes($count)

This will fetch a string of C<$count> random bytes containing cryptographically secure random data.

=func random_hex($count)

This will fetch a string of C<$count> random bytes containing cryptographically secure random data and hex encode it (so the result will be twice as many bytes).

=func random_base64($count)

This will fetch a string of C<$count> random bytes containing cryptographically secure random data and base64 encode it (so the result will be about 33% larger).

=func random_base64url($count)

This will fetch a string of C<$count> random bytes containing cryptographically secure random data and base64url encode it (so the result will be about 33% larger).

=func random_uuid()

This will generate a cryptographically random UUIDv4.

=func random_integer($max)

This will fetch a random integer between zero (inclusive) and C<$max> (exclusive).

=func random_number

This will fetch a random (floating point) number between zero and C<$max>. The entropy will be equal to the size of a Perl integer (8 bytes on most platforms).

=head1 Backends

The current backends are tried in order:

=over 4

=item * L<Crypt::SysRandom::XS|Crypt::SysRandom::XS>

=item * C<RtlGenRandom> using L<Win32::API|Win32::API>

=item * C</dev/urandom>

=back
