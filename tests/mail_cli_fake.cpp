#include <memory>
#include "aribb61/arib_std_b61.h"
#include "card.h"

ARIB_STD_B61 *aribb61_create_with_card(std::unique_ptr<AcasCardClient> card);

class MailFixtureCard final : public AcasCardClient {
public:
    void set_proxy(const std::string&) override {}
    bool get_identity(acas_card_identity& value) override {
        value.ca_system_id = 0x1234;
        value.module_id = {1, 2, 3, 4, 5, 6};
        value.message_partition_length = 8;
        return true;
    }
    bool process_ecm(const std::vector<uint8_t>&, acas_ecm_result&) override { return false; }
    bool process_emm(const std::vector<uint8_t>&, uint16_t&) override { return true; }
    bool process_individual_message(const std::vector<uint8_t>&, const std::vector<uint8_t>& code,
                                    std::vector<uint8_t>& decoded) override {
        decoded = code;
        return true;
    }
};

extern "C" ARIB_STD_B61 *create_fixture_arib_std_b61(void)
{
    return aribb61_create_with_card(std::make_unique<MailFixtureCard>());
}
