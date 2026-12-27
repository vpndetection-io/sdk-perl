use strict;
use warnings;

use lib 't/lib';

use Mojo::IOLoop;
use Mojo::Promise;
use Mojo::Server::Daemon;
use Mojo::UserAgent;
use Mojolicious;
use Test::More;
use VPNDetection;
use VPNDetectionTest;

# A proxy's user name and password are the proxy's alone. Mojolicious 9.55 sent them
# to the server behind it too, on every request but the first of a connection, which
# is why Makefile.PL requires a later one.

my $body = VPNDetectionTest::lookup_case('required-only-not-vpn')->{body};
my (@seen, $connects, $proxy_login);

my $app = Mojolicious->new;
$app->log->level('fatal');
$app->routes->get('/*ip' => sub {
    my $c = shift;
    push @seen, [$c->tx->connection, $c->req->headers->proxy_authorization];
    $c->render(json => { %$body, ip => $c->param('ip') });
});
# An https:// listener takes Mojolicious's own test certificate.
my $origin = Mojo::Server::Daemon->new(app => $app, silent => 1, listen => ['https://127.0.0.1']);
$origin->start;
my $origin_port = $origin->ports->[0];

# The least CONNECT proxy: it notes the login it was given, then passes bytes along.
my $proxy_id = Mojo::IOLoop->server({ address => '127.0.0.1' } => sub {
    my ($loop, $client) = @_;
    my ($head, $up) = ('');
    $client->on(read => sub {
        my ($stream, $bytes) = @_;
        return $up->write($bytes) if $up;
        $head .= $bytes;
        return unless $head =~ /\r\n\r\n\z/;
        $connects++;
        ($proxy_login) = $head =~ /^Proxy-Authorization: (\S.*?)\r$/mi;
        Mojo::IOLoop->client({ address => '127.0.0.1', port => $origin_port } => sub {
            my ($loop, $err, $server) = @_;
            die "the proxy cannot reach the origin: $err" if $err;
            $up = $server;
            $server->on(read => sub { $client->write($_[1]) });
            $server->on(close => sub { $client->close });
            $client->on(close => sub { $server->close });
            $client->write("HTTP/1.1 200 Connection established\r\n\r\n");
        });
    });
});
my $proxy_port = Mojo::IOLoop->acceptor($proxy_id)->port;

my $ua = Mojo::UserAgent->new(insecure => 1);
$ua->proxy->https("http://puser:psecret\@127.0.0.1:$proxy_port");
my $client = VPNDetection->new(
    api_key => 'k', base_url => "https://127.0.0.1:$origin_port", retries => 0, timeout => 10, ua => $ua,
);

my $error;
$client->lookup_p('8.8.8.8')
    ->then(sub { $client->lookup_p('1.1.1.1') })
    ->then(sub { $client->lookup_p('9.9.9.9') })
    ->catch(sub { $error = shift })
    ->wait;

is $error, undef, 'three lookups through the proxy are answered';
is scalar @seen, 3, 'each reached the origin';
is $connects, 1, 'on one connection, or a second request would prove nothing';
like $proxy_login, qr/\ABasic /, 'the proxy was given its login';
is_deeply [map { $_->[1] } @seen], [undef, undef, undef], 'the origin never was';

done_testing;
