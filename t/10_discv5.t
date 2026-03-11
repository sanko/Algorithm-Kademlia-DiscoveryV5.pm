use v5.40;
use Test2::V0;
use blib;
use Algorithm::Kademlia::DiscoveryV5::Crypto;
use Algorithm::Kademlia::DiscoveryV5::Handshake;
use Algorithm::Kademlia::DiscoveryV5::Session;
use Crypt::PK::ECC;
use Digest::SHA qw[sha256];
#
subtest 'Crypto (Masking)' => sub {
    my $crypto   = Algorithm::Kademlia::DiscoveryV5::Crypto->new();
    my $dest_id  = sha256('node2');
    my $iv       = pack 'H*', '01' x 16;
    my $header   = 'discv5' . ( "\x00" x 20 );
    my $masked   = $crypto->mask( $dest_id, $iv, $header );
    my $unmasked = $crypto->unmask( $dest_id, $iv, $masked );
    is $unmasked, $header, 'Mask/Unmask roundtrip';
};
subtest 'Handshake & Session' => sub {
    my $id1          = sha256('initiator');
    my $id2          = sha256('responder');
    my $pk1          = Crypt::PK::ECC->new()->generate_key('secp256k1');
    my $pk2          = Crypt::PK::ECC->new()->generate_key('secp256k1');
    my $hs1          = Algorithm::Kademlia::DiscoveryV5::Handshake->new( local_id => $id1, remote_id => $id2, priv_key => $pk1 );
    my $id_nonce     = pack 'H*', '01' x 16;
    my $remote_nonce = pack 'H*', '02' x 12;

    # Mock ENR for responder
    package Mock::ENR {
        sub new        ( $class, $pk ) { bless { pk => $pk }, $class }
        sub public_key ($self)         { $self->{pk}->export_key_raw('public') }
        sub node_id    ($self)         { sha256( $self->public_key ) }
        sub encode     ( $self, $pk )  {'encoded_enr'}
    }
    my $enr2      = Mock::ENR->new($pk2);
    my $enr1_bin  = 'node1_enr';
    my $res1      = $hs1->create_response( $id_nonce, $remote_nonce, $enr2, $enr1_bin );
    my $session1  = $res1->{session};
    my $auth_data = $res1->{auth_data};
    ok $session1, 'Initiator session created';

    # Responder side
    my $hs2 = Algorithm::Kademlia::DiscoveryV5::Handshake->new( local_id => $id2, remote_id => $id1, priv_key => $pk2 );

    # Mock ENR for establish_session
    no warnings 'redefine', 'once';
    local *Net::Libp2p::Protocol::ENR::decode = sub { bless { kv => { secp256k1 => $pk1->export_key_raw('public') } }, 'Net::Libp2p::Protocol::ENR' };
    local *Net::Libp2p::Protocol::ENR::public_key = sub { $_[0]->{kv}{secp256k1} };
    my $res2     = $hs2->establish_session( $auth_data, $id_nonce, $remote_nonce );
    my $session2 = $res2->{session};
    ok $session2, 'Responder session established';

    # Test encryption/decryption between sessions
    my $msg = 'Hello, Kademlia!';
    my $iv  = pack 'H*', '01' x 12;
    my $ad  = 'associated data';
    my $ct  = $session1->encrypt( $msg, $iv, $ad );
    my $pt  = $session2->decrypt( $ct, $iv, $ad );
    is $pt, $msg, 'Communication successful';
};
#
done_testing;
