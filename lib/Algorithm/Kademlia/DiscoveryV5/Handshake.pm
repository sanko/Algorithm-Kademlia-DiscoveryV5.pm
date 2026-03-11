use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5::Handshake v1.1.0 {
    use Crypt::PK::ECC;
    use Algorithm::Kademlia::DiscoveryV5::Crypto;
    use Algorithm::Kademlia::DiscoveryV5::Session;
    use Algorithm::Kademlia::RLP qw(rlp_encode rlp_decode);
    #
    field $local_id  : param;
    field $remote_id : param;
    field $priv_key  : param;    # Local private key (ECC)
    field $ephemeral_priv = Crypt::PK::ECC->new();
    field $crypto         = Algorithm::Kademlia::DiscoveryV5::Crypto->new();
    #
    ADJUST {
        $ephemeral_priv->generate_key('secp256k1');
    }

    method create_response ( $id_nonce, $remote_nonce, $remote_enr, $local_enr_bin ) {

        # Challenge data: "discovery-v5" || id-nonce || remote-nonce
        my $challenge_data = 'discovery-v5' . $id_nonce . $remote_nonce;
        my $sig            = $priv_key->sign_message($challenge_data);

        # Derive shared secret
        my $remote_pub_bin = $remote_enr->public_key();
        my $remote_pub     = Crypt::PK::ECC->new();
        $remote_pub->import_key_raw( $remote_pub_bin, 'secp256k1' );
        my $shared_secret = $ephemeral_priv->shared_secret($remote_pub);

        # Derive keys (Initiator side)
        my ( $read_key, $write_key ) = $crypto->derive_keys( $shared_secret, $local_id, $remote_id, $id_nonce );
        my $session = Algorithm::Kademlia::DiscoveryV5::Session->new( read_key => $read_key, write_key => $write_key, remote_id => $remote_id );

        # AuthData: src-id || sig-size || eph-key-size || id-signature || eph-pubkey || record
        my $eph_pub   = $ephemeral_priv->export_key_raw('public');
        my $auth_data = $local_id;
        $auth_data .= pack( "C", length($sig) );
        $auth_data .= pack( "C", length($eph_pub) );
        $auth_data .= $sig;
        $auth_data .= $eph_pub;
        $auth_data .= $local_enr_bin;
        return { session => $session, auth_data => $auth_data };
    }

    method establish_session ( $auth_data, $id_nonce, $remote_nonce ) {

        # Parsing AuthData
        my $src_id             = substr $auth_data, 0, 32;
        my $sig_size           = unpack 'C', substr( $auth_data, 32, 1 );
        my $eph_size           = unpack 'C', substr( $auth_data, 33, 1 );
        my $sig                = substr $auth_data, 34, $sig_size;
        my $remote_eph_pub_bin = substr $auth_data, 34 + $sig_size, $eph_size;
        my $remote_enr_bin     = substr $auth_data, 34 + $sig_size + $eph_size;

        # Decode remote ENR
        my $remote_enr            = Net::Libp2p::Protocol::ENR->decode($remote_enr_bin);
        my $remote_static_pub_bin = $remote_enr->public_key();

        # Derive shared secret
        my $remote_e_pub = Crypt::PK::ECC->new();
        $remote_e_pub->import_key_raw( $remote_eph_pub_bin, 'secp256k1' );
        my $shared_secret = $priv_key->shared_secret($remote_e_pub);

        # Verify signature over challenge data
        my $remote_s_pub = Crypt::PK::ECC->new();
        $remote_s_pub->import_key_raw( $remote_static_pub_bin, 'secp256k1' );
        my $challenge_data = 'discovery-v5' . $id_nonce . $remote_nonce;
        die 'Handshake signature verification failed' unless $remote_s_pub->verify_message( $sig, $challenge_data );

        # Derive keys (Responder side)
        my ( $write_key, $read_key ) = $crypto->derive_keys( $shared_secret, $remote_id, $local_id, $id_nonce );
        my $session = Algorithm::Kademlia::DiscoveryV5::Session->new( read_key => $read_key, write_key => $write_key, remote_id => $remote_id );
        return { session => $session, enr => $remote_enr };
    }
};
#
1;
