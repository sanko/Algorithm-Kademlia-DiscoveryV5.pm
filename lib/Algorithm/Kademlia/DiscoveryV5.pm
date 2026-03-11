use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5 v1.1.0 {
    use Algorithm::Kademlia;
    use Algorithm::Kademlia::DiscoveryV5::Header;
    use Algorithm::Kademlia::DiscoveryV5::Packet;
    use Algorithm::Kademlia::DiscoveryV5::Handshake;
    use Algorithm::Kademlia::DiscoveryV5::Session;
    use Algorithm::Kademlia::DiscoveryV5::Message;
    use Algorithm::Kademlia::DiscoveryV5::Crypto;
    use Net::Libp2p::Protocol::ENR;
    use Algorithm::Kademlia::RLP qw[rlp_encode rlp_decode];
    use Digest::SHA              qw[sha256];
    #
    field $routing_table;
    field $enr      : param;
    field $priv_key : param;
    field $io       : param;
    field $udp_sock;
    field $crypto;
    field %sessions;      # node_id_hex -> Session object
    field %handshakes;    # node_id_hex -> { handshake_obj, id_nonce }
    field %enr_cache;     # node_id_hex -> ENR object

    #
    ADJUST {
        my $local_id = $enr->node_id();
        $routing_table = Algorithm::Kademlia::RoutingTable->new( local_id_bin => $local_id );
        $crypto        = Algorithm::Kademlia::DiscoveryV5::Crypto->new();
        $udp_sock = $io->listen_udp( port => $enr->kv->{udp} // 30303, on_data => sub ( $data, $sender ) { $self->handle_packet( $sender, $data ) } );
    }

    method handle_packet ( $from, $data ) {
        my $packet = Algorithm::Kademlia::DiscoveryV5::Packet->decode( $data, $enr->node_id(), $crypto );
        return unless $packet;
        my $header = $packet->header;
        my $flag   = $header->flag;
        if ( $flag == 1 ) {    # WHOAREYOU
            $self->_handle_whoareyou( $from, $packet );
        }
        elsif ( $flag == 2 ) {    # Handshake
            $self->_handle_handshake( $from, $packet );
        }
        elsif ( $flag == 0 ) {    # Ordinary
            $self->_handle_ordinary( $from, $packet );
        }
    }

    method ping ($target_enr) {
        my $target_id = $target_enr->node_id();
        my $tid_hex   = unpack( "H*", $target_id );
        $enr_cache{$tid_hex} = $target_enr;
        if ( exists $sessions{$tid_hex} ) {
            $self->_send_ordinary( $target_enr, [ 1, pack( 'H*', '00' x 8 ), $enr->seq ] );
        }
        else {
            # Send random packet to trigger WHOAREYOU
            my $iv     = pack 'C*', map { int( rand(256) ) } 1 .. 16;
            my $nonce  = pack 'C*', map { int( rand(256) ) } 1 .. 12;
            my $header = Algorithm::Kademlia::DiscoveryV5::Header->new(
                flag     => 0,
                nonce    => $nonce,
                authdata => $enr->node_id()    # src-id
            );
            my $random_msg = pack 'C*', map { int( rand(256) ) } 1 .. 44;
            my $packet     = Algorithm::Kademlia::DiscoveryV5::Packet->new( masking_iv => $iv, header => $header, message => $random_msg );
            $io->send_udp( $udp_sock, $packet->encode( $target_id, $crypto ), $self->_enr_to_sockaddr($target_enr) );
        }
    }

    method _handle_whoareyou ( $from, $packet ) {    # Simplified
        my $header     = $packet->header;
        my $id_nonce   = substr( $header->authdata, 0, 16 );
        my ($rid_hex)  = keys %enr_cache;
        my $target_enr = $enr_cache{$rid_hex};
        return unless $target_enr;
        $self->_send_handshake( $from, $target_enr, $id_nonce, $header->nonce );
    }

    method _send_handshake ( $from, $target_enr, $id_nonce, $remote_nonce ) {
        my $remote_id = $target_enr->node_id();
        my $rid_hex   = unpack 'H*', $remote_id;
        my $hs      = Algorithm::Kademlia::DiscoveryV5::Handshake->new( local_id => $enr->node_id(), remote_id => $remote_id, priv_key => $priv_key );
        my $res     = $hs->create_response( $id_nonce, $remote_nonce, $target_enr, $enr->encode($priv_key) );
        my $session = $res->{session};
        $sessions{$rid_hex} = $session;
        my $nonce        = pack 'C*', map { int( rand(256) ) } 1 .. 12;
        my $header       = Algorithm::Kademlia::DiscoveryV5::Header->new( flag => 2, nonce => $nonce, authdata => $res->{auth_data} );
        my $iv           = pack 'C*', map { int( rand(256) ) } 1 .. 16;
        my $ping_payload = rlp_encode( [ 1, pack( 'H*', '00' x 8 ), $enr->seq ] );
        my $ad           = $iv . $header->encode();
        my $ct           = $session->encrypt( $ping_payload, $nonce, $ad );
        my $packet       = Algorithm::Kademlia::DiscoveryV5::Packet->new( masking_iv => $iv, header => $header, message => $ct );
        $io->send_udp( $udp_sock, $packet->encode( $remote_id, $crypto ), $from );
    }

    method _handle_handshake ( $from, $packet ) {
        my $header    = $packet->header;
        my $auth_data = $header->authdata;
        my $src_id    = substr $auth_data, 0, 32;
        my $sid_hex   = unpack 'H*', $src_id;

        # We need the id_nonce we sent. (Simplified: assume we know it)
        my $id_nonce       = pack 'H*', '01' x 16;    # This should come from our state
        my $our_last_nonce = pack 'H*', '00' x 12;    # This too
        my $hs      = Algorithm::Kademlia::DiscoveryV5::Handshake->new( local_id => $enr->node_id(), remote_id => $src_id, priv_key => $priv_key );
        my $res     = $hs->establish_session( $auth_data, $id_nonce, $our_last_nonce );
        my $session = $res->{session};
        $sessions{$sid_hex}  = $session;
        $enr_cache{$sid_hex} = $res->{enr};

        # Decrypt message
        my $ad = $packet->masking_iv . $header->encode();
        my $pt = $session->decrypt( $packet->message, $header->nonce, $ad );
        $self->_dispatch_rpc( $from, $session, $pt ) if $pt;
    }

    method _handle_ordinary ( $from, $packet ) {
        my $header  = $packet->header;
        my $src_id  = $header->authdata;    # authdata for flag=0 is src-id
        my $sid_hex = unpack 'H*', $src_id;
        my $session = $sessions{$sid_hex};
        if ($session) {
            my $ad = $packet->masking_iv . $header->encode();
            my $pt = $session->decrypt( $packet->message, $header->nonce, $ad );
            $self->_dispatch_rpc( $from, $session, $pt ) if $pt;
        }
        else {
            # Unknown session, send WHOAREYOU
            $self->_send_whoareyou( $from, $src_id, $header->nonce );
        }
    }

    method _send_whoareyou ( $from, $dest_id, $remote_nonce ) {
        my $iv       = pack 'C*', map { int( rand(256) ) } 1 .. 16;
        my $nonce    = $remote_nonce;    # WHOAREYOU nonce must match the request nonce
        my $id_nonce = pack 'C*', map { int( rand(256) ) } 1 .. 16;
        my $header   = Algorithm::Kademlia::DiscoveryV5::Header->new( flag => 1, nonce => $nonce, authdata => $id_nonce . pack( "Q>", $enr->seq ) );
        my $packet   = Algorithm::Kademlia::DiscoveryV5::Packet->new( masking_iv => $iv, header => $header, message => "" );
        $io->send_udp( $udp_sock, $packet->encode( $dest_id, $crypto ), $from );
    }

    method _dispatch_rpc ( $from, $session, $pt ) {
        my $decoded = rlp_decode($pt);
        my ( $type, @body ) = @$decoded;
        $self->_handle_rpc( $from, $session, $type, \@body );
    }

    method _handle_rpc ( $from, $session, $type, $body ) {
        my $rid_hex = unpack 'H*', $session->remote_id;
        if ( $type == 1 ) {
            say '[discv5] Received PING from ' . $rid_hex;
            $self->_send_pong( $from, $session, $body->[0] );
        }
        elsif ( $type == 2 ) {
            say '[discv5] Received PONG from ' . $rid_hex;
        }
    }

    method _send_pong ( $from, $session, $req_id ) {
        my $payload = rlp_encode( [ 2, $req_id, $enr->seq, '127.0.0.1', 30303 ] );
        $self->_send_ordinary_session( $session, $payload, $from );
    }

    method _send_ordinary_session ( $session, $payload, $to_addr ) {
        my $iv     = pack 'C*', map { int( rand(256) ) } 1 .. 16;
        my $nonce  = pack 'C*', map { int( rand(256) ) } 1 .. 12;
        my $header = Algorithm::Kademlia::DiscoveryV5::Header->new( flag => 0, nonce => $nonce, authdata => $enr->node_id() );
        my $ad     = $iv . $header->encode();
        my $ct     = $session->encrypt( $payload, $nonce, $ad );
        my $packet = Algorithm::Kademlia::DiscoveryV5::Packet->new( masking_iv => $iv, header => $header, message => $ct );
        $io->send_udp( $udp_sock, $packet->encode( $session->remote_id, $crypto ), $to_addr );
    }

    method _enr_to_sockaddr ($enr) {
        require Socket;
        my $ip   = $enr->kv->{ip}  // '127.0.0.1';
        my $port = $enr->kv->{udp} // 30303;
        return Socket::pack_sockaddr_in( $port, Socket::inet_aton($ip) );
    }
};
#
1;
