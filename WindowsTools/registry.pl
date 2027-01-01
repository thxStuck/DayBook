use strict;
use warnings;
use Parse::Win32Registry;
use JSON::PP;
my $root = Parse::Win32Registry->new($ARGV[0])->get_root_key;
die "Cannot read registry root\n" unless $root;
my @stack = ([$root, '']);
my %seen;
my $json = JSON::PP->new->utf8;
while (@stack) {
    my ($key, $parent) = @{pop @stack};
    next if $seen{$key->get_offset}++;
    my $path = $parent . $key->get_name;
    my %fields = (KeyPath => $path, KeyOffset => $key->get_offset."");
    my $ts = eval { $key->get_timestamp };
    $fields{LastWrite} = $ts."" if defined $ts;
    my @values = eval { $key->get_list_of_values };
    warn $@ if $@;
    print $json->encode(\%fields), "\n" unless @values;
    for my $v (@values) {
        eval {
            my $data = $v->get_data_as_string;
            print $json->encode({%fields, ValueName => $v->get_name."",
                  ValueType => $v->get_type_as_string."", ValueData => $data."" }), "\n";
        };
        warn $@ if $@;
    }
    my @children = eval { $key->get_list_of_subkeys };
    warn $@ if $@;
    push @stack, map { [$_, $path."\\"] } @children;
}
