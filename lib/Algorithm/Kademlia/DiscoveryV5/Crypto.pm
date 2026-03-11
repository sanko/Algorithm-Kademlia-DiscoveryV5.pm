use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5::Crypto v1.1.0 {
    use Crypt::Mac::HMAC qw[hmac];
    use Digest::SHA qw[sha256];
    use Crypt::Mode::CTR;
    #
    method mask ( $dest_id, $iv, $header ) {
        my $key = substr( $dest_id, 0, 16 );
        my $m   = Crypt::Mode::CTR->new('AES');
        return $m->encrypt( $header, $key, $iv );
    }

    method unmask ( $dest_id, $iv, $masked_header ) {
        my $key = substr( $dest_id, 0, 16 );
        my $m   = Crypt::Mode::CTR->new('AES');
        return $m->decrypt( $masked_header, $key, $iv );
    }

    method derive_keys ( $shared_secret, $id1, $id2, $challenge_data ) {

        # Discovery v5 Key Derivation Function (KDF)
        my $info         = 'discovery v5 key derivation' . $id1 . $id2;
        my $prk          = hmac 'SHA256', $challenge_data, $shared_secret;
        my $key_material = hmac 'SHA256', $prk,            $info . chr(1);
        return ( substr( $key_material, 0, 16 ), substr( $key_material, 16, 16 ) );
    }
};
#
1;
