use v5.40;
use Test2::V0;
use blib;
use Algorithm::Kademlia::RLP qw[rlp_encode rlp_decode];
use Math::BigInt;
#
subtest 'Scalars' => sub {
    is rlp_encode('dog'), "\x83dog",      'dog';
    is rlp_encode(''),    "\x80",         'empty string';
    is rlp_encode(0),     "\x80",         'zero';
    is rlp_encode(15),    "\x0f",         'single byte < 0x80';
    is rlp_encode(1024),  "\x82\x04\x00", '1024';
};
subtest 'BigInt' => sub {
    my $bi = Math::BigInt->new('0x0400');
    is rlp_encode($bi), "\x82\x04\x00", 'BigInt 1024';
};
subtest 'Arrays' => sub {
    is rlp_encode( [] ),                             "\xc0",                             'empty array';
    is rlp_encode( [ 'dog', 'cat' ] ),               "\xc8\x83dog\x83cat",               'array of strings';
    is rlp_encode( [ [], [ [] ], [ [], [ [] ] ] ] ), "\xc7\xc0\xc1\xc0\xc3\xc0\xc1\xc0", 'nested arrays';
};
subtest 'Roundtrip' => sub {
    my $data = [ 'foo', 123, ['bar'], Math::BigInt->new(456) ];
    my $enc  = rlp_encode($data);
    my $dec  = rlp_decode($enc);

    # Helper to decode integers from raw RLP bytes
    sub _dec_int {
        my $bin = shift;
        return 0         if $bin eq '' || $bin eq "\x00";    # Simplified for tests
        return ord($bin) if length($bin) == 1;
        return Math::BigInt->from_hex( "0x" . unpack( "H*", $bin ) )->numify;
    }
    is $dec->[0],             'foo',   'str';
    is _dec_int( $dec->[1] ), 123,     'int';
    is $dec->[2],             ['bar'], 'nested';
    is _dec_int( $dec->[3] ), 456,     'bigint';
};
subtest 'Long strings' => sub {
    my $long = "a" x 60;
    my $enc  = rlp_encode($long);
    is substr( $enc, 0, 2 ), "\xb8\x3c", 'prefix for 60 bytes';
    is rlp_decode($enc),     $long,      'roundtrip long string';
};
#
done_testing;
