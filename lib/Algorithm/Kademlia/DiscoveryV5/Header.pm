use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5::Header v1.1.0 {
    field $protocol_id : param : reader //= 'discv5';
    field $version     : param : reader //= 1;
    field $flag        : param : reader;
    field $nonce       : param : reader //= undef;    # Only for flag 0, 2
    field $authdata    : param : reader;
    #
    method encode () {
        my $res = $protocol_id;
        $res .= pack 'n', $version;
        $res .= pack 'C', $flag;
        return $res . $authdata if $flag == 1;    # [id-nonce (16), enr-seq (8)]
        $res .= $nonce;
        $res .= pack 'n', length($authdata);
        return $res . $authdata;
    }

    sub decode ( $class, $data ) {
        return undef if length($data) < 9;
        my $proto = substr( $data, 0, 6 );
        return undef unless $proto eq 'discv5';
        my $ver  = unpack( "n", substr( $data, 6, 2 ) );
        my $flag = unpack( "C", substr( $data, 8, 1 ) );
        if ( $flag == 1 ) {

            # WHOAREYOU: protocol-id (6), version (2), flag (1), id-nonce (16), enr-seq (8)
            return undef if length($data) < 9 + 16 + 8;
            my $authdata = substr( $data, 9, 16 + 8 );
            return $class->new( protocol_id => $proto, version => $ver, flag => $flag, authdata => $authdata );
        }
        else {
            # Ordinary/Handshake: protocol-id (6), version (2), flag (1), nonce (12), authdata-size (2)
            return undef if length($data) < 23;
            my $nonce = substr( $data, 9, 12 );
            my $size  = unpack( "n", substr( $data, 21, 2 ) );
            return undef if length($data) < 23 + $size;
            my $authdata = substr( $data, 23, $size );
            return $class->new( protocol_id => $proto, version => $ver, flag => $flag, nonce => $nonce, authdata => $authdata );
        }
    }
};
1;
