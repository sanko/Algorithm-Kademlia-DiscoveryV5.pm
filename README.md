# NAME

Algorithm::Kademlia::DiscoveryV5 - Discovery v5.1 protocol implementation

# SYNOPSIS

```perl
use Algorithm::Kademlia::DiscoveryV5;
use Net::Libp2p::Protocol::ENR;

my $enr = Net::Libp2p::Protocol::ENR->new(...);
my $priv_key = ...; # Crypt::PK::ECC object
my $io = ...; # IO handling object

my $discv5 = Algorithm::Kademlia::DiscoveryV5->new(
    enr      => $enr,
    priv_key => $priv_key,
    io       => $io
);

# Send a PING to another node
$discv5->ping($target_enr);
```

# DESCRIPTION

This module implements the Ethereum Node Discovery Protocol v5.1 (discv5). It handles ENR-based node discovery, secure
session establishment via handshake (v5.1 format), and RPC message dispatching.

It utilizes AES-128-CTR for header masking and AES-128-GCM for message encryption, aligning with the latest DevP2P
specifications.

# METHODS

## ping( $target\_enr )

Sends a PING message to the specified ENR.

If no secure session exists with the target node, it sends a random packet to trigger a `WHOAREYOU` challenge and
initiates a handshake.

## handle\_packet( $from, $data )

Processes an incoming UDP packet. This is normally called by the `io` object's callback.

# AUTHOR

Sanko Robinson <sanko@cpan.org>

# COPYRIGHT

Copyright (C) 2008-2026 by Sanko Robinson.

This library is free software; you can redistribute it and/or modify it under the terms of the Artistic License 2.0.
