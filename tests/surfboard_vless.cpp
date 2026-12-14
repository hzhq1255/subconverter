#include "generator/config/subexport.h"
#include "parser/subparser.h"
#include <iostream>

int main()
{
    const std::string uri = "vless://00000000-0000-4000-8000-000000000001@server.example:443?"
                            "type=tcp&encryption=none&flow=xtls-rprx-vision&sni=cover.example&security=";
    const std::string reality = uri + "reality&pbk=" + std::string(43, 'A');
    std::vector<Proxy> nodes;
    auto add = [&](const std::string &link) { explode(link, nodes.emplace_back()); };
    add(reality + "&sid=00ab#HK-one");
    add(reality + "#HK-two");
    add(uri + "tls&alpn=h2%2Chttp%2F1.1#US");
    add(uri + "reality#missing-key");
    add(reality + "&sid=abc#odd-id");
    add(uri + "tls&type=ws#wrong-transport");
    add(uri + "tls&alpn=h2%0Ainvalid#unsafe");
    add("hysteria2://example@server.example:443?sni=cover.example#backup");

    extra_settings settings;
    settings.enable_rule_generator = false;
    std::vector<RulesetContent> rules;
    ProxyGroupConfig group;
    group.Name = "Region";
    group.Type = ProxyGroupType::Select;
    group.Proxies = {"^HK-"};
    const std::string base = "[Proxy]\n[Proxy Group]\n[Rule]\nFINAL,Region\n";
    auto output = proxyToSurge(nodes, base, rules, {group}, -3, settings);
    if(output.find("Region = select,HK-one,HK-two") == std::string::npos ||
       output.find("reality-short-id=00ab") == std::string::npos ||
       output.find("US = vless, server.example, 443, username=00000000-0000-4000-8000-000000000001, tls=true") == std::string::npos ||
       output.find("alpn=\"h2,http/1.1\"") == std::string::npos ||
       output.find("sni=cover.example, flow=xtls-rprx-vision") == std::string::npos ||
       output.find("backup = hysteria2") == std::string::npos ||
       output.find("missing-key") != std::string::npos || output.find("odd-id") != std::string::npos ||
       output.find("unsafe") != std::string::npos || output.find("wrong-transport") != std::string::npos)
    {
        std::cerr << output;
        return 1;
    }
    settings.nodelist = true;
    return proxyToSurge(nodes, "", rules, {}, 4, settings).find(" = vless,") != std::string::npos;
}
