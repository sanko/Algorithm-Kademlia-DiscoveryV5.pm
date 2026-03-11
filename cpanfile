requires 'Algorithm::Kademlia', 'v1.0.1';
requires 'Crypt::AuthEnc::GCM';
requires 'Crypt::Mac::HMAC';
requires 'Crypt::Mode::CTR';
requires 'Crypt::PK::ECC';
requires 'Digest::SHA';
requires 'Math::BigInt';
requires 'Net::Libp2p::Protocol::ENR';
requires 'Scalar::Util';
requires 'perl', 'v5.40.0';
on configure => sub {
    requires 'Module::Build::Tiny', '0.034';
    requires 'perl',                'v5.40.0';
};
on build => sub {
    requires 'Module::Build::Tiny';
};
on test => sub {
    requires 'Test2::V0';
};
