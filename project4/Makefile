EXPLOITS_DIR := exploits

TARGETS := task_i1 task_i2 task_i3 task_ii1 task_ii2 task_ii3

.PHONY: all clean $(TARGETS)

all: $(TARGETS)

task_i1: $(EXPLOITS_DIR)/shop_exploit.py
	cp $< $@
	chmod +x $@

task_i2: $(EXPLOITS_DIR)/secure_random_exploit.py
	cp $< $@
	chmod +x $@

task_i3: $(EXPLOITS_DIR)/simple_shell_exploit.py
	cp $< $@
	chmod +x $@

task_ii1: $(EXPLOITS_DIR)/ret2flag_exploit.py
	cp $< $@
	chmod +x $@

task_ii2: $(EXPLOITS_DIR)/agenthacker_exploit.py
	cp $< $@
	chmod +x $@

task_ii3: $(EXPLOITS_DIR)/hard_rop_exploit.py
	cp $< $@
	chmod +x $@

clean:
	rm -f $(TARGETS)
