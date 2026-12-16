#include "generator/config/subexport.h"
#include "parser/subparser.h"
#include <iostream>

int main()
{
    const std::string uri = "vless://00000000-0000-4000-8000-000000000001@server.example:443?"
                            "type=tcp&encryption=none&flow=xtls-rprx-vision&sni=cover.example&security=";
    const std::string key(43, 'A');
    const std::string reality = uri + "reality&pbk=" + key;
    std::vector<Proxy> nodes;
    auto add = [&](const std::string &link) { explode(link, nodes.emplace_back()); };
    add(reality + "&fp=chrome#no-sid");
    add(reality + "&sid=00ab&fp=ios#with-sid");
    add(reality + "&sid=#empty-sid");
    add(uri + "tls&fp=chrome#tls");
    add(reality + "&sid=0012#numeric-sid");
    add(uri + "reality&fp=chrome#missing-key");
    add("vless://00000000-0000-4000-8000-000000000001@server.example:80?type=tcp&security=none#plain");

    extra_settings settings;
    settings.enable_rule_generator = false;
    settings.clash_new_field_name = true;
    std::vector<RulesetContent> rules;
    const auto output = proxyToClash(nodes, "", rules, {}, false, settings);
    const auto proxies = YAML::Load(output)["proxies"];
    if(proxies.size() != 6 ||
       !proxies[0]["tls"].as<bool>() ||
       proxies[0]["reality-opts"]["public-key"].as<std::string>() != key ||
       proxies[0]["reality-opts"]["short-id"].as<std::string>() != "" ||
       proxies[0]["client-fingerprint"].as<std::string>() != "chrome" ||
       proxies[0]["fingerprint"] ||
       proxies[1]["reality-opts"]["public-key"].as<std::string>() != key ||
       proxies[1]["reality-opts"]["short-id"].as<std::string>() != "00ab" ||
       proxies[1]["client-fingerprint"].as<std::string>() != "ios" ||
       proxies[2]["reality-opts"]["public-key"].as<std::string>() != key ||
       proxies[2]["client-fingerprint"].as<std::string>() != "random" ||
       proxies[3]["reality-opts"] || !proxies[3]["tls"].as<bool>() ||
       proxies[3]["client-fingerprint"].as<std::string>() != "chrome" ||
       proxies[4]["reality-opts"]["short-id"].as<std::string>() != "0012" ||
       proxies[4]["reality-opts"]["short-id"].Tag() != "tag:yaml.org,2002:str" ||
       proxies[5]["name"].as<std::string>() != "plain" ||
       proxies[5]["tls"].as<bool>() || proxies[5]["reality-opts"])
    {
        std::cerr << output;
        return 1;
    }
}
