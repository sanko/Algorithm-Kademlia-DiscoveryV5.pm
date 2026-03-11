package Algorithm::Kademlia::RLP v1.1.0 {
    use v5.40;
    use parent 'Exporter';
    our @EXPORT_OK = qw[rlp_encode rlp_decode];
    use Math::BigInt;
    use Scalar::Util qw[looks_like_number];

    sub rlp_encode ($data) {
        if ( !ref $data ) {

            # Canonical RLP: Zero is empty byte string -> \x80
            # We must be careful: the scalar "0" is a number.
            return "\x80" if defined($data) && $data eq '0';
            if ( $data =~ /^[1-9]\d*$/ ) {    # Positive integer
                my $bin = _encode_int($data);
                return $bin if length($bin) == 1 && ord($bin) < 0x80;
                return chr( 0x80 + length($bin) ) . $bin;
            }

            # Byte string (including empty string)
            my $bin = $data;
            return "\x80"                            if length($bin) == 0;
            return $bin                              if length($bin) == 1 && ord($bin) < 0x80;
            return chr( 0x80 + length($bin) ) . $bin if length($bin) <= 55;
            my $len_bin = _encode_int( length($bin) );
            return chr( 0xb7 + length($len_bin) ) . $len_bin . $bin;
        }
        elsif ( ref $data eq 'Math::BigInt' ) {
            if ( $data->is_zero ) { return "\x80"; }
            my $bin = _encode_int($data);
            return $bin if length($bin) == 1 && ord($bin) < 0x80;
            return chr( 0x80 + length($bin) ) . $bin;
        }
        elsif ( ref $data eq 'ARRAY' ) {
            my $payload = join( '', map { rlp_encode($_) } @$data );
            return chr( 0xc0 + length($payload) ) . $payload if length($payload) <= 55;
            my $len_bin = _encode_int( length($payload) );
            return chr( 0xf7 + length($len_bin) ) . $len_bin . $payload;
        }
        die 'RLP cannot encode ' . ref($data);
    }

    sub rlp_decode ( $data, $consumed_ref = undef ) {
        my $pos = 0;
        my $res = _rlp_decode_recursive( $data, \$pos );
        $$consumed_ref = $pos if defined $consumed_ref;
        return $res;
    }

    sub _rlp_decode_recursive ( $data, $pos_ref ) {
        if ( $$pos_ref >= length($data) ) { return ""; }
        my $prefix = ord( substr( $data, $$pos_ref, 1 ) );
        $$pos_ref++;
        return chr $prefix if $prefix <= 0x7f;
        if ( $prefix <= 0xb7 ) {
            my $len = $prefix - 0x80;
            my $res = substr( $data, $$pos_ref, $len );
            $$pos_ref += $len;
            return $res;
        }
        if ( $prefix <= 0xbf ) {
            my $len_len = $prefix - 0xb7;
            my $len_bin = substr( $data, $$pos_ref, $len_len );
            $$pos_ref += $len_len;
            my $len = _decode_int_internal($len_bin);
            my $res = substr( $data, $$pos_ref, $len );
            $$pos_ref += $len;
            return $res;
        }
        if ( $prefix <= 0xf7 ) {
            my $len = $prefix - 0xc0;
            my $end = $$pos_ref + $len;
            my @list;
            push @list, _rlp_decode_recursive( $data, $pos_ref ) while $$pos_ref < $end;
            return \@list;
        }
        my $len_len = $prefix - 0xf7;
        my $len_bin = substr( $data, $$pos_ref, $len_len );
        $$pos_ref += $len_len;
        my $len = _decode_int_internal($len_bin);
        my $end = $$pos_ref + $len;
        my @list;
        push @list, _rlp_decode_recursive( $data, $pos_ref ) while $$pos_ref < $end;
        return \@list;
    }

    sub _encode_int ($val) {
        my $hex;
        if ( ref $val eq 'Math::BigInt' ) {
            $hex = $val->as_hex();
            $hex =~ s/^0x//;
        }
        else {
            $hex = sprintf '%x', $val;
        }
        $hex = "0$hex" if length($hex) % 2;
        return pack 'H*', $hex;
    }

    sub _decode_int_internal ($bin) {
        return 0 if $bin eq '';
        my $hex = unpack( 'H*', $bin );
        Math::BigInt->from_hex("0x$hex")->numify();
    }
};
#
1;
