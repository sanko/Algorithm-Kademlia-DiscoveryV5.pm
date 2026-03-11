use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5::Message v1.1.0 {
    use Algorithm::Kademlia::RLP qw[rlp_encode rlp_decode];
    use constant { PING => 1, PONG => 2, FINDNODE => 3, NODES => 4, TALKREQ => 5, TALKRESP => 6, REGSOP => 7, REGCONF => 8, TICKET => 9 };
    #
    method encode ( $type, $data ) { rlp_encode( [ $type, $data ] ); }

    sub decode ( $class, $data ) {
        my $arr = rlp_decode($data);
        die 'Invalid discv5 message' unless ref $arr eq 'ARRAY' && @$arr >= 2;
        return ( $arr->[0], $arr->[1] );
    }
};
#
1;
