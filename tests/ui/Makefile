# Host render of the on-device UI. Needs LVGL fetched by `idf.py build` once.
ROOT  := ../..
LVGL  := $(ROOT)/firmware/managed_components/lvgl__lvgl
UI    := $(ROOT)/firmware/components/pocketui
BUILD := build
OUT   := out
SRCS  := $(shell find $(LVGL)/src -name '*.c')
OBJS  := $(patsubst $(LVGL)/%.c,$(BUILD)/lvgl/%.o,$(SRCS))
CFLAGS := -O1 -g -w -DLV_CONF_INCLUDE_SIMPLE -I$(BUILD) -I$(LVGL) -I$(UI)/include

.PHONY: render clean
render: $(BUILD)/render
	@mkdir -p $(OUT)
	./$(BUILD)/render
	@for f in $(OUT)/*.ppm; do sips -s format png "$$f" --out "$${f%.ppm}.png" >/dev/null; done
	@find $(OUT) -name '*.ppm' -delete
	@echo "PNGs in tests/ui/$(OUT)/"

# lv_conf.h is generated from LVGL's own template so it tracks the LVGL
# version; the options mirror firmware/sdkconfig.defaults.
$(BUILD)/lv_conf.h: $(LVGL)/lv_conf_template.h Makefile
	@mkdir -p $(BUILD)
	sed -e 's/^#if 0 .*Set this to "1" to enable content.*/#if 1/' \
	    -e 's/^#define LV_COLOR_DEPTH .*/#define LV_COLOR_DEPTH 16/' \
	    -e 's/^#define LV_MEM_SIZE .*/#define LV_MEM_SIZE (1024 * 1024)/' \
	    -e 's/^#define LV_FONT_MONTSERRAT_14 0/#define LV_FONT_MONTSERRAT_14 1/' \
	    -e 's/^#define LV_FONT_MONTSERRAT_16 0/#define LV_FONT_MONTSERRAT_16 1/' \
	    -e 's/^#define LV_FONT_MONTSERRAT_20 0/#define LV_FONT_MONTSERRAT_20 1/' \
	    -e 's/^#define LV_FONT_MONTSERRAT_48 0/#define LV_FONT_MONTSERRAT_48 1/' \
	    -e 's/^#define LV_USE_QRCODE 0/#define LV_USE_QRCODE 1/' $< > $@

$(BUILD)/lvgl/%.o: $(LVGL)/%.c $(BUILD)/lv_conf.h
	@mkdir -p $(dir $@)
	@$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/render: render.c $(UI)/src/ui.c $(UI)/src/ui_wifi.c $(UI)/src/ui_internal.h $(UI)/include/ui.h $(OBJS)
	$(CC) $(CFLAGS) -Wall -Wextra -Wno-unused-parameter -o $@ render.c $(UI)/src/ui.c $(UI)/src/ui_wifi.c $(OBJS) -lm

# Removes only this directory's generated build/ and out/ folders.
clean:
	rm -rf $(BUILD) $(OUT)
