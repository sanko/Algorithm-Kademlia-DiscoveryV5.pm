use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5::Packet v1.1.0 {
    field $masking_iv : param : reader;
    field $header     : param : reader;    # Header object
    field $message    : param : reader;    # Encrypted message (or empty)

    #
    method encode ( $dest_id, $crypto ) {
        my $masked_header = $crypto->mask( $dest_id, $masking_iv, $header->encode() );
        return $masking_iv . $masked_header . $message;
    }

    sub decode ( $class, $data, $local_id, $crypto ) {
        return undef if length($data) < 39;    # 16 (IV) + 23 (min header)
        my $iv   = substr( $data, 0, 16 );
        my $rest = substr( $data, 16 );

        # Unmask first 9 bytes to check the flag
        my $masked_9   = substr( $rest, 0, 9 );
        my $unmasked_9 = $crypto->unmask( $local_id, $iv, $masked_9 );
        return undef unless defined $unmasked_9;
        my $flag = unpack 'C', substr( $unmasked_9, 8, 1 );
        my $header_size;
        if ( $flag == 1 ) {

            # WHOAREYOU has a fixed header size of 9 (static) + 24 (authdata) = 33
            $header_size = 33;
        }
        else {
            # Unmask 23 bytes to get authdata size
            my $masked_23   = substr( $rest, 0, 23 );
            my $unmasked_23 = $crypto->unmask( $local_id, $iv, $masked_23 );
            return undef unless defined $unmasked_23;
            my $authdata_size = unpack 'n', substr( $unmasked_23, 21, 2 );
            $header_size = 23 + $authdata_size;
        }
        return undef if length($rest) < $header_size;
        my $masked_header = substr( $rest, 0, $header_size );
        my $header_bin    = $crypto->unmask( $local_id, $iv, $masked_header );
        my $header        = Algorithm::Kademlia::DiscoveryV5::Header->decode($header_bin);
        return undef unless $header;
        my $message = substr( $rest, $header_size );
        $class->new( masking_iv => $iv, header => $header, message => $message );
    }
};
#
1;
