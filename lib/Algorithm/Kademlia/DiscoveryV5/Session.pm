use v5.40;
use feature 'class';
no warnings 'experimental::class';
#
class Algorithm::Kademlia::DiscoveryV5::Session v1.1.0 {
    use Crypt::AuthEnc::GCM;
    #
    field $read_key  : param;
    field $write_key : param;
    field $remote_id : param : reader;
    field $last_seen = 0;
    #
    method encrypt ( $data, $iv, $ad ) {
        my $ae = Crypt::AuthEnc::GCM->new( 'AES', $write_key, $iv );
        $ae->adata_add($ad);
        my $ct = $ae->encrypt_add($data);
        return $ct . $ae->encrypt_done();
    }

    method decrypt ( $ciphertext, $iv, $ad ) {
        return undef if length($ciphertext) < 16;
        my $tag = substr( $ciphertext, -16, 16, '' );
        my $ae  = Crypt::AuthEnc::GCM->new( 'AES', $read_key, $iv );
        $ae->adata_add($ad);
        my $pt = $ae->decrypt_add($ciphertext);
        return $pt if $ae->decrypt_done($tag);
        return undef;
    }
    method update_last_seen () { $last_seen = time(); }
};
#
1;
