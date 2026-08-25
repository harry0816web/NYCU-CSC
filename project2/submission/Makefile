all: icmp_redirect pharm_attack icmp_task4

icmp_redirect: icmp_redirect.cpp
	g++ -O2 -Wall icmp_redirect.cpp -o icmp_redirect

pharm_attack: pharm_attack.cpp
	g++ -O2 -Wall pharm_attack.cpp -o pharm_attack -lnetfilter_queue

icmp_task4: icmp_task4.cpp
	g++ -O2 -Wall icmp_task4.cpp -o icmp_task4 -lnetfilter_queue

clean:
	rm -f icmp_redirect
