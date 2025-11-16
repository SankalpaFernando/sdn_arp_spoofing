import redis

r = redis.Redis(host='192.168.1.47',port=6379)

entries = r.xrange('dhcp_stream','-','+')

for entry_id, entry in entries:
    print(entry_id,entry)